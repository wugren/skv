use std::{
    collections::{BTreeSet, HashMap},
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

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
    client_credentials::{
        AkId, AllowedKeys, ClientCredential, ClientCredentialManager, CredentialEdit,
        CredentialError, CredentialPolicy, CredentialStatus, Environment, Expiry, IssueRequest,
        IssuedCredential, Scopes, SourceNet, random_client_id,
    },
    key_management::{KeyError, KeyId, VaultAccessError, VaultSession},
    logging::CredentialUsage,
    notification::NotificationSetting,
    storage::{ServiceStorage, SharedAudit, report_storage_error},
};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
const MAX_LABEL: usize = 200;
const EXPIRING_WINDOW_SECONDS: i64 = 30 * 86_400;
const AUDIT_TIMEOUT: Duration = Duration::from_millis(500);

type Failure = (StatusCode, Value);

fn failure(status: StatusCode) -> Failure {
    (status, json!({"error": status.canonical_reason()}))
}

fn completed_failure(ak_id: &str) -> Failure {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "error": StatusCode::SERVICE_UNAVAILABLE.canonical_reason(),
            "operation_completed": true,
            "ak_id": ak_id,
        }),
    )
}

fn respond(result: Result<Value, Failure>) -> HttpResult<HyperResponse> {
    match result {
        Ok(value) => super::response_with(StatusCode::OK, value),
        Err((status, body)) => super::response_with(status, body),
    }
}

fn status(error: CredentialError) -> StatusCode {
    match error {
        CredentialError::InvalidInput => StatusCode::BAD_REQUEST,
        CredentialError::NotFound => StatusCode::NOT_FOUND,
        CredentialError::InvalidState => StatusCode::CONFLICT,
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

fn clock() -> Result<(u64, i64), Failure> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?;
    let now_ms = i64::try_from(elapsed.as_millis())
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?;
    Ok((elapsed.as_secs(), now_ms))
}

fn ak_param(request: &HyperRequest) -> Result<AkId, Failure> {
    request
        .param("ak_id")
        .map_err(|_| failure(StatusCode::BAD_REQUEST))
        .and_then(|raw| AkId::parse_hex(raw).map_err(|_| failure(StatusCode::BAD_REQUEST)))
}

async fn manager<'a>(
    storage: &'a ServiceStorage,
) -> Result<&'a ClientCredentialManager, Failure> {
    storage
        .credentials()
        .await
        .map_err(|error| failure(status(error)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default, deserialize_with = "present")]
    label: Option<String>,
    #[serde(default, deserialize_with = "present")]
    ak_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    environment: Option<String>,
    #[serde(default, deserialize_with = "present")]
    source: Option<String>,
    #[serde(default, deserialize_with = "present")]
    status: Option<String>,
    #[serde(default, deserialize_with = "present")]
    limit: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    cursor: Option<String>,
}

struct Filter {
    label: Option<String>,
    ak_id: Option<AkId>,
    environment: Option<Environment>,
    source: Option<SourceNet>,
    status: Option<CredentialStatus>,
    limit: usize,
    cursor: Option<(i64, AkId)>,
}

fn parse_status(name: &str) -> Result<CredentialStatus, Failure> {
    match name {
        "active" => Ok(CredentialStatus::Active),
        "disabled" => Ok(CredentialStatus::Disabled),
        "expired" => Ok(CredentialStatus::Expired),
        "revoked" => Ok(CredentialStatus::Revoked),
        _ => Err(failure(StatusCode::BAD_REQUEST)),
    }
}

fn parse_cursor(text: &str) -> Result<(i64, AkId), ()> {
    let (issued, id) = text.split_once('.').ok_or(())?;
    if issued.is_empty() || !issued.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let issued = issued.parse().map_err(|_| ())?;
    Ok((issued, AkId::parse_hex(id).map_err(|_| ())?))
}

impl ListParams {
    fn into_filter(self) -> Result<Filter, Failure> {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(failure(StatusCode::BAD_REQUEST));
        }
        let environment = self
            .environment
            .as_deref()
            .map(Environment::parse)
            .transpose()
            .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
        let source = self
            .source
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
        let status = self
            .status
            .as_deref()
            .map(parse_status)
            .transpose()?;
        let ak_id = self
            .ak_id
            .as_deref()
            .map(AkId::parse_hex)
            .transpose()
            .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
        let cursor = self
            .cursor
            .as_deref()
            .map(parse_cursor)
            .transpose()
            .map_err(|()| failure(StatusCode::BAD_REQUEST))?;
        Ok(Filter {
            label: self.label.map(|text| text.to_lowercase()),
            ak_id,
            environment,
            source,
            status,
            limit: limit as usize,
            cursor,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    label: String,
    environment: String,
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<i64>>,
    #[serde(default)]
    scopes: Option<Vec<String>>,
    #[serde(default)]
    allowed_keys: Option<Vec<String>>,
    #[serde(default)]
    allowed_cidrs: Option<Vec<String>>,
    #[serde(default)]
    device_id: Option<String>,
    #[serde(default)]
    rate_limit: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    notify_on_sign: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present")]
    notify_channels: Option<Option<Vec<String>>>,
}

// An externally tagged variant requires a single field and rejects duplicate IDs.
#[derive(Deserialize)]
enum AddAllowedKeyBody {
    #[serde(rename = "key_id")]
    KeyId(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditBody {
    #[serde(default, deserialize_with = "present")]
    label: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    environment: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    expires_at: Option<Option<i64>>,
    #[serde(default, deserialize_with = "present")]
    scopes: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "present")]
    allowed_keys: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "present")]
    allowed_cidrs: Option<Option<Vec<String>>>,
    #[serde(default, deserialize_with = "present")]
    device_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "present")]
    rate_limit: Option<Option<u32>>,
    #[serde(default, deserialize_with = "present")]
    notify_on_sign: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present")]
    notify_channels: Option<Option<Vec<String>>>,
}

fn status_name(status: CredentialStatus) -> &'static str {
    match status {
        CredentialStatus::Active => "active",
        CredentialStatus::Disabled => "disabled",
        CredentialStatus::Expired => "expired",
        CredentialStatus::Revoked => "revoked",
    }
}

fn credential_json(
    info: &ClientCredential,
    usage: Option<&CredentialUsage>,
    stats_available: bool,
    now: u64,
) -> Value {
    let (all_keys, allowed_keys) = match &info.policy.allowed_keys {
        AllowedKeys::Only(keys) => (false, json!(keys.iter().map(|key| key.to_hex()).collect::<Vec<_>>())),
        AllowedKeys::All => (true, Value::Null),
    };
    json!({
        "ak_id": info.ak_id.to_hex(),
        "client_id": info.client_id.to_hex(),
        "label": info.label,
        "environment": info.environment.name(),
        "issued_by": info.issued_by,
        "issued_at": info.issued_at,
        "expires_at": info.expires_at,
        "rotated_at": info.rotated_at,
        "revoked_at": info.revoked_at,
        "status": status_name(info.status(now as i64)),
        "expired": info.expires_at.is_some_and(|deadline| now as i64 >= deadline),
        "scopes": info.policy.scopes.names(),
        "allowed_keys": allowed_keys,
        "all_keys": all_keys,
        "allowed_cidrs": info.policy.allowed_cidrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "device_id": info.policy.device_id,
        "rate_limit": info.policy.rate_limit,
        "notify_on_sign": info.policy.notify.enabled,
        "notify_channels": info.policy.notify.channels.iter()
            .map(|channel| channel.as_str()).collect::<Vec<_>>(),
        "last_used_at_ms": if stats_available {
            usage.and_then(|value| value.last_used_at_ms)
        } else {
            None
        },
        "signatures": if stats_available {
            Some(usage.map_or(0, |value| value.signatures))
        } else {
            None
        },
        "denied": if stats_available {
            Some(usage.map_or(0, |value| value.denied))
        } else {
            None
        },
    })
}

fn matches(info: &ClientCredential, filter: &Filter, now: i64) -> bool {
    if let Some(label) = &filter.label {
        if !info.label.to_lowercase().contains(label) {
            return false;
        }
    }
    if filter.ak_id.is_some_and(|id| info.ak_id != id) {
        return false;
    }
    if filter.environment.is_some_and(|environment| info.environment != environment) {
        return false;
    }
    if filter.source.is_some_and(|source| {
        !info.policy.allowed_cidrs.iter().any(|entry| *entry == source)
    }) {
        return false;
    }
    if filter.status.is_some_and(|status| info.status(now) != status) {
        return false;
    }
    true
}

pub(super) fn summary(all: &[ClientCredential], now: i64) -> Value {
    let count = |status: CredentialStatus| all.iter().filter(|info| info.status(now) == status).count();
    let environment = |environment: Environment| {
        all.iter().filter(|info| info.environment == environment).count()
    };
    let horizon = now.saturating_add(EXPIRING_WINDOW_SECONDS);
    let expiring = all.iter().filter(|info| {
        let status = info.status(now);
        status != CredentialStatus::Revoked
            && status != CredentialStatus::Expired
            && info.expires_at.is_some_and(|deadline| deadline <= horizon)
    }).count();
    let without_expiry = all.iter().filter(|info| {
        info.status(now) != CredentialStatus::Revoked && info.expires_at.is_none()
    }).count();
    json!({
        "total": all.len(),
        "by_status": {
            "active": count(CredentialStatus::Active),
            "disabled": count(CredentialStatus::Disabled),
            "expired": count(CredentialStatus::Expired),
            "revoked": count(CredentialStatus::Revoked),
        },
        "by_environment": {
            "production": environment(Environment::Production),
            "staging": environment(Environment::Staging),
            "development": environment(Environment::Development),
        },
        "expiring_within_30_days": expiring,
        "without_expiry": without_expiry,
    })
}

async fn usage(
    storage: &ServiceStorage,
) -> (Option<HashMap<[u8; 16], CredentialUsage>>, bool) {
    let Some(log) = storage.logs.get() else {
        return (None, false);
    };
    match log.credential_usage().await {
        Ok(usage) => (Some(usage), true),
        Err(_) => (None, false),
    }
}

async fn record_audit(
    audit: &SharedAudit,
    identity: &AdminIdentity,
    action: AuditAction,
    object: AuditObject,
) -> bool {
    let Some(log) = audit.get() else {
        report_storage_error("client credential audit unavailable");
        return false;
    };
    let event = AuditEvent {
        actor: AuditActor::Administrator(identity.subject().to_owned()),
        action,
        object: Some(object),
        source_ip: None,
    };
    match timeout(AUDIT_TIMEOUT, log.record(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            report_storage_error("client credential audit write failed");
            false
        }
        Err(_) => {
            report_storage_error("client credential audit write timed out");
            false
        }
    }
}

async fn list(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let filter = request
        .query::<ListParams>()
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?
        .into_filter()?;
    let (now_secs, _) = clock()?;
    let manager = manager(storage.as_ref()).await?;
    let all = manager.list(None).await.map_err(|error| failure(status(error)))?;
    let now = now_secs as i64;
    let (usage, stats_available) = usage(storage.as_ref()).await;

    let mut selected: Vec<&ClientCredential> = all
        .iter()
        .filter(|info| matches(info, &filter, now))
        .collect();
    selected.sort_by(|left, right| {
        right
            .issued_at
            .cmp(&left.issued_at)
            .then_with(|| right.ak_id.cmp(&left.ak_id))
    });
    if let Some((issued, id)) = filter.cursor {
        selected.retain(|info| {
            info.issued_at < issued || (info.issued_at == issued && info.ak_id < id)
        });
    }
    let more = selected.len() > filter.limit;
    let page = &selected[..selected.len().min(filter.limit)];
    let entries: Vec<Value> = page
        .iter()
        .map(|info| {
            credential_json(
                info,
                usage.as_ref().and_then(|map| map.get(&info.client_id.0)),
                stats_available,
                now_secs,
            )
        })
        .collect();
    let next_cursor = more
        .then(|| page.last().map(|info| format!("{}.{}", info.issued_at, info.ak_id.to_hex())))
        .flatten();
    Ok(json!({
        "credentials": entries,
        "next_cursor": next_cursor,
        "summary": summary(&all, now),
        "stats_available": stats_available,
    }))
}

async fn detail(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = ak_param(&request)?;
    let (now_secs, _) = clock()?;
    let manager = manager(storage.as_ref()).await?;
    let info = manager
        .get(id)
        .await
        .map_err(|error| failure(status(error)))?
        .ok_or_else(|| failure(StatusCode::NOT_FOUND))?;
    let (usage, stats_available) = usage(storage.as_ref()).await;
    Ok(credential_json(
        &info,
        usage.as_ref().and_then(|map| map.get(&info.client_id.0)),
        stats_available,
        now_secs,
    ))
}

async fn issue(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let body: IssueBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let (now_secs, _) = clock()?;
    if body.label.trim().is_empty()
        || body.label.len() > MAX_LABEL
        || body.label.chars().any(char::is_control)
    {
        return Err(failure(StatusCode::BAD_REQUEST));
    }
    let environment = Environment::parse(&body.environment)
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let expiry = match body.expires_at {
        None => Expiry::Default,
        Some(None) => Expiry::Never,
        Some(Some(deadline)) => {
            if deadline <= now_secs as i64 {
                return Err(failure(StatusCode::BAD_REQUEST));
            }
            Expiry::At(deadline)
        }
    };
    let mut scopes = Scopes::NONE;
    let scope_names = body.scopes.unwrap_or_else(|| vec!["sign".to_owned()]);
    for name in scope_names {
        scopes = scopes.union(
            Scopes::parse_name(&name).map_err(|_| failure(StatusCode::BAD_REQUEST))?,
        );
    }
    let allowed_keys = body
        .allowed_keys
        .unwrap_or_default()
        .into_iter()
        .map(|text| KeyId::parse_hex(&text).map_err(|_| failure(StatusCode::BAD_REQUEST)))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let allowed_cidrs = body
        .allowed_cidrs
        .unwrap_or_default()
        .into_iter()
        .map(|text| text.parse::<SourceNet>().map_err(|_| failure(StatusCode::BAD_REQUEST)))
        .collect::<Result<Vec<_>, _>>()?;
    let notify_on_sign = match body.notify_on_sign {
        None => false,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(value)) => value,
    };
    let notify_channels = match body.notify_channels {
        None => Vec::new(),
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(raw)) => {
            let channels = super::notifications::parse_channels(raw)?;
            super::notifications::validate_channels_exist(storage.as_ref(), &channels).await?;
            channels
        }
    };
    let client_id = random_client_id().map_err(|error| failure(status(error)))?;
    let request = IssueRequest {
        client_id,
        environment,
        label: body.label,
        issued_by: identity.subject().to_owned(),
        expiry,
        policy: CredentialPolicy {
            scopes,
            allowed_keys: AllowedKeys::Only(allowed_keys),
            allowed_cidrs,
            device_id: body.device_id,
            rate_limit: body.rate_limit,
            notify: NotificationSetting {
                enabled: notify_on_sign,
                channels: notify_channels,
            },
        },
    };
    let manager = manager(storage.as_ref()).await?;
    let issued = manager
        .issue(request)
        .await
        .map_err(|error| failure(status(error)))?;
    if !record_audit(
        &storage.audit,
        &identity,
        AuditAction::CredentialIssued,
        AuditObject::Credential(issued.credential.ak_id),
    )
    .await
    {
        return Err(completed_failure(&issued.credential.ak_id.to_hex()));
    }
    issued_json(&issued, storage, now_secs).await
}

async fn issued_json(
    issued: &IssuedCredential,
    storage: &ServiceStorage,
    now: u64,
) -> Result<Value, Failure> {
    let (usage, stats_available) = usage(storage).await;
    let mut value = credential_json(
        &issued.credential,
        usage.as_ref().and_then(|map| map.get(&issued.credential.client_id.0)),
        stats_available,
        now,
    );
    value["token"] = json!(issued.expose_token());
    Ok(value)
}

async fn edit(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = ak_param(&request)?;
    let body: EditBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    if body.label.is_none()
        && body.environment.is_none()
        && body.expires_at.is_none()
        && body.scopes.is_none()
        && body.allowed_keys.is_none()
        && body.allowed_cidrs.is_none()
        && body.device_id.is_none()
        && body.rate_limit.is_none()
        && body.notify_on_sign.is_none()
        && body.notify_channels.is_none()
    {
        return Err(failure(StatusCode::BAD_REQUEST));
    }
    let label = match body.label {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(label)) => {
            if label.trim().is_empty()
                || label.len() > MAX_LABEL
                || label.chars().any(char::is_control)
            {
                return Err(failure(StatusCode::BAD_REQUEST));
            }
            Some(label)
        }
    };
    let environment = match body.environment {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(name)) => Some(
            Environment::parse(&name).map_err(|_| failure(StatusCode::BAD_REQUEST))?,
        ),
    };
    let scopes = match body.scopes {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(names)) => {
            let mut scopes = Scopes::NONE;
            for name in names {
                scopes = scopes.union(
                    Scopes::parse_name(&name).map_err(|_| failure(StatusCode::BAD_REQUEST))?,
                );
            }
            Some(scopes)
        }
    };
    let allowed_keys = match body.allowed_keys {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(keys)) => Some(
            keys.into_iter()
                .map(|text| KeyId::parse_hex(&text).map_err(|_| failure(StatusCode::BAD_REQUEST)))
                .collect::<Result<BTreeSet<_>, _>>()?,
        ),
    };
    let allowed_cidrs = match body.allowed_cidrs {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(cidrs)) => Some(
            cidrs
                .into_iter()
                .map(|text| text.parse::<SourceNet>().map_err(|_| failure(StatusCode::BAD_REQUEST)))
                .collect::<Result<Vec<_>, _>>()?,
        ),
    };
    let notify_on_sign = match body.notify_on_sign {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(value)) => Some(value),
    };
    let notify_channels = match body.notify_channels {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(raw)) => {
            let channels = super::notifications::parse_channels(raw)?;
            super::notifications::validate_channels_exist(storage.as_ref(), &channels).await?;
            Some(channels)
        }
    };
    let (now_secs, _) = clock()?;
    let edit = CredentialEdit {
        label,
        environment,
        expires_at: body.expires_at,
        scopes,
        allowed_keys,
        allowed_cidrs,
        device_id: body.device_id,
        rate_limit: body.rate_limit,
        notify_on_sign,
        notify_channels,
    };
    let manager = manager(storage.as_ref()).await?;
    let info = manager
        .update_credential(id, edit)
        .await
        .map_err(|error| failure(status(error)))?;
    if !record_audit(
        &storage.audit,
        &identity,
        AuditAction::ClientPolicyChanged,
        AuditObject::Credential(id),
    )
    .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    let (usage, stats_available) = usage(storage.as_ref()).await;
    Ok(credential_json(
        &info,
        usage.as_ref().and_then(|map| map.get(&info.client_id.0)),
        stats_available,
        now_secs,
    ))
}

async fn add_allowed_key(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &ServiceStorage,
    vault: Arc<VaultSession>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth).await.map_err(failure)?;
    let id = ak_param(&request)?;
    let AddAllowedKeyBody::KeyId(raw) = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let key = KeyId::parse_hex(&raw).map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let expires = tokio::task::spawn_blocking(move || {
        vault.with_store(|store| store.get_key(key).map(|info| info.expires))
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?
    .map_err(|error| match error {
        VaultAccessError::Locked(state) => (
            StatusCode::LOCKED,
            json!({"error": "Locked", "state": state.name()}),
        ),
        VaultAccessError::Key(KeyError::NotFound) => failure(StatusCode::NOT_FOUND),
        VaultAccessError::Key(KeyError::Expired) => failure(StatusCode::CONFLICT),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE),
    })?;
    let (now, _) = clock()?;
    if expires.is_some_and(|deadline| now >= deadline) {
        return Err(failure(StatusCode::CONFLICT));
    }
    let added = manager(storage).await?
        .add_allowed_key(id, key, expires)
        .await
        .map_err(|error| failure(status(error)))?;
    if added && !record_audit(
        &storage.audit,
        &identity,
        AuditAction::ClientPolicyChanged,
        AuditObject::Credential(id),
    )
    .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    Ok(json!({"ak_id": id.to_hex(), "key_id": key.to_hex(), "added": added}))
}

async fn enable(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    lifecycle(request, auth, storage, Lifecycle::Enable).await
}

async fn disable(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    lifecycle(request, auth, storage, Lifecycle::Disable).await
}

enum Lifecycle {
    Enable,
    Disable,
}

async fn lifecycle(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
    action: Lifecycle,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = ak_param(&request)?;
    let (now_secs, _) = clock()?;
    let manager = manager(storage.as_ref()).await?;
    let (info, audit_action) = match action {
        Lifecycle::Enable => (
            manager.enable(id).await.map_err(|error| failure(status(error)))?,
            AuditAction::ClientEnabled,
        ),
        Lifecycle::Disable => (
            manager.disable(id).await.map_err(|error| failure(status(error)))?,
            AuditAction::ClientDisabled,
        ),
    };
    if !record_audit(
        &storage.audit,
        &identity,
        audit_action,
        AuditObject::Client(info.client_id),
    )
    .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    let (usage, stats_available) = usage(storage.as_ref()).await;
    Ok(credential_json(
        &info,
        usage.as_ref().and_then(|map| map.get(&info.client_id.0)),
        stats_available,
        now_secs,
    ))
}

async fn rotate(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = ak_param(&request)?;
    let (now_secs, _) = clock()?;
    let manager = manager(storage.as_ref()).await?;
    let issued = manager
        .rotate(id)
        .await
        .map_err(|error| failure(status(error)))?;
    if !record_audit(
        &storage.audit,
        &identity,
        AuditAction::CredentialRotated,
        AuditObject::Credential(id),
    )
    .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    issued_json(&issued, storage.as_ref(), now_secs).await
}

async fn revoke(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = ak_param(&request)?;
    let (now_secs, _) = clock()?;
    let manager = manager(storage.as_ref()).await?;
    let info = manager
        .revoke(id)
        .await
        .map_err(|error| failure(status(error)))?;
    if !record_audit(
        &storage.audit,
        &identity,
        AuditAction::CredentialRevoked,
        AuditObject::Credential(id),
    )
    .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    let (usage, stats_available) = usage(storage.as_ref()).await;
    Ok(credential_json(
        &info,
        usage.as_ref().and_then(|map| map.get(&info.client_id.0)),
        stats_available,
        now_secs,
    ))
}

async fn remove(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = ak_param(&request)?;
    let manager = manager(storage.as_ref()).await?;
    manager
        .delete(id)
        .await
        .map_err(|error| failure(status(error)))?;
    if !record_audit(
        &storage.audit,
        &identity,
        AuditAction::CredentialDeleted,
        AuditObject::Credential(id),
    )
    .await
    {
        return Err(completed_failure(&id.to_hex()));
    }
    Ok(json!({"deleted": true, "ak_id": id.to_hex()}))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
) {
    let list_route = "/api/admin/v1/client-credentials";
    let detail_route = "/api/admin/v1/client-credentials/:ak_id";
    let grant_route = "/api/admin/v1/client-credentials/:ak_id/allowed-keys";
    let enable_route = "/api/admin/v1/client-credentials/:ak_id/enable";
    let disable_route = "/api/admin/v1/client-credentials/:ak_id/disable";
    let rotate_route = "/api/admin/v1/client-credentials/:ak_id/rotate";
    let revoke_route = "/api/admin/v1/client-credentials/:ak_id/revoke";

    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(list_route, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(list(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(list_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(issue(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(detail_route, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(detail(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(detail_route, Method::PATCH, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(edit(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(detail_route, Method::DELETE, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(remove(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(grant_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            let vault = vault.clone();
            async move { respond(add_allowed_key(request, &auth, &storage, vault).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(enable_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(enable(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(disable_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(disable(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(rotate_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(rotate(request, &auth, &storage).await) }
        });
    }
    {
        let storage = storage.clone();
        server.serve(revoke_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(revoke(request, &auth, &storage).await) }
        });
    }
}
