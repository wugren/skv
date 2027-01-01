mod bindings;
mod http;
mod protocol;
#[cfg(test)]
mod tests;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ::http::Method;
use serde_json::{Value, json};
use sfo_http::http_server::{HttpServer, Request};
use sfo_http::hyper_server::{HyperHttpServer, HyperRequest, HyperResponse};
use tokio::time::timeout;

use crate::audit::{AuditAction, AuditActor, AuditEvent, AuditObject};
use crate::client_credentials::{
    self, AuthenticatedCredential, ClientCredentialManager, ClientId, Scopes,
};
use crate::key_management::{
    KeyError, KeyId, VaultAccessError, VaultSession, VaultState,
};
use crate::logging::{EventKind, LogEntry, Outcome, ReasonCode, SigningMode};
use crate::notification::{SignNotificationFacts, dispatch_sign_notification};
use crate::storage::{ServiceStorage, report_storage_error};

use self::bindings::{BindingError, BindingStore, GrantKey, LeaseError};

const AUDIT_TIMEOUT: Duration = Duration::from_millis(500);
const KEYS_ROUTE: &str = "/api/agent/v1/keys";
const BINDINGS_ROUTE: &str = "/api/agent/v1/bindings";
const SIGN_ROUTE: &str = "/api/agent/v1/sign";
const MAX_BLOB: usize = 64 * 1024;
const MAX_SIGN_DATA: usize = 1024 * 1024;
const MAX_BINDING_ID: usize = 128;
const MAX_KEY_OR_SIGNATURE_BLOB: usize = 16 * 1024;

pub(crate) struct AgentService {
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    bindings: BindingStore,
}

impl AgentService {
    async fn credentials(&self) -> Result<&ClientCredentialManager, http::AgentFailure> {
        self.storage
            .credentials()
            .await
            .map_err(|_| http::AgentFailure::Unavailable)
    }
}

fn source_ip(request: &HyperRequest) -> Option<std::net::IpAddr> {
    request
        .peer_addr()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
        .map(|addr| addr.ip().to_canonical())
}

fn now() -> Result<(u64, i64), http::AgentFailure> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| http::AgentFailure::Unavailable)?;
    let secs = elapsed.as_secs();
    let ms = i64::try_from(elapsed.as_millis()).map_err(|_| http::AgentFailure::Unavailable)?;
    Ok((secs, ms))
}

fn grant_key(grant: &AuthenticatedCredential) -> GrantKey {
    GrantKey {
        ak_id: grant.ak_id(),
        client_id: grant.client_id(),
        revision: grant.revision(),
        expires_at: grant.expires_at(),
    }
}

async fn audit_event(service: &AgentService, event: AuditEvent) -> bool {
    let Some(log) = service.storage.audit.get() else {
        report_storage_error("agent audit unavailable");
        return false;
    };
    match timeout(AUDIT_TIMEOUT, log.record(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            report_storage_error("agent audit write failed");
            false
        }
        Err(_) => {
            report_storage_error("agent audit write timed out");
            false
        }
    }
}

async fn audit_auth_denied(service: &AgentService, source_ip: Option<std::net::IpAddr>) {
    let _ = audit_event(
        service,
        AuditEvent {
            actor: AuditActor::Unknown,
            action: AuditAction::AuthenticationDenied,
            object: None,
            source_ip,
        },
    )
    .await;
}

async fn authenticate(
    request: &HyperRequest,
    service: &AgentService,
    source_ip: Option<std::net::IpAddr>,
) -> Result<AuthenticatedCredential, http::AgentFailure> {
    let key = match http::parse_bearer(request) {
        Ok(key) => key,
        Err(failure) => {
            audit_auth_denied(service, source_ip).await;
            return Err(failure);
        }
    };
    let (ak_id, secret) = match client_credentials::parse_token(&key) {
        Ok(parts) => parts,
        Err(_) => {
            audit_auth_denied(service, source_ip).await;
            return Err(http::AgentFailure::AuthFailed);
        }
    };
    let manager = match service.storage.credentials().await {
        Ok(manager) => manager,
        Err(_) => {
            audit_auth_denied(service, source_ip).await;
            return Err(http::AgentFailure::Unavailable);
        }
    };
    let grant = match manager.verify_login(ak_id, secret, source_ip).await {
        Ok(grant) => grant,
        Err(_) => {
            audit_auth_denied(service, source_ip).await;
            return Err(http::AgentFailure::AuthFailed);
        }
    };
    let audited = audit_event(
        service,
        AuditEvent {
            actor: AuditActor::Client(grant.client_id()),
            action: AuditAction::CredentialUse,
            object: Some(AuditObject::Credential(grant.ak_id())),
            source_ip,
        },
    )
    .await;
    if !audited {
        return Err(http::AgentFailure::Unavailable);
    }
    Ok(grant)
}

async fn deny(
    service: &AgentService,
    grant: &AuthenticatedCredential,
    object: AuditObject,
    source_ip: Option<std::net::IpAddr>,
) -> http::AgentFailure {
    let audited = audit_event(
        service,
        AuditEvent {
            actor: AuditActor::Client(grant.client_id()),
            action: AuditAction::AuthorizationDenied,
            object: Some(object),
            source_ip,
        },
    )
    .await;
    if audited {
        http::AgentFailure::Denied
    } else {
        http::AgentFailure::Unavailable
    }
}

async fn write_sign_log(
    service: &AgentService,
    started: Instant,
    client_id: ClientId,
    key_id: Option<KeyId>,
    outcome: Outcome,
    reason: Option<ReasonCode>,
    source_ip: Option<std::net::IpAddr>,
    signing_mode: Option<SigningMode>,
) -> bool {
    let Some(log) = service.storage.logs.get() else {
        report_storage_error("agent sign log unavailable");
        return false;
    };
    let Ok((_, now_ms)) = now() else {
        report_storage_error("agent sign log clock unavailable");
        return false;
    };
    let duration_ms = i64::try_from(started.elapsed().as_millis()).unwrap_or(i64::MAX);
    let entry = LogEntry {
        occurred_at_ms: now_ms,
        event_kind: EventKind::SignRequest,
        outcome,
        client_id: Some(crate::logging::ClientId(client_id.0)),
        source_ip,
        key_id: key_id.map(|id| crate::logging::KeyId(id.0)),
        duration_ms: Some(duration_ms),
        reason_code: reason,
        signing_mode,
    };
    match log.add_log(entry).await {
        Ok(()) => true,
        Err(_) => {
            report_storage_error("agent sign log write failed");
            false
        }
    }
}

fn vault_reason(state: VaultState) -> ReasonCode {
    match state {
        VaultState::Locked => ReasonCode::VaultLocked,
        VaultState::Uninitialized => ReasonCode::VaultUninitialized,
        VaultState::Unlocked => ReasonCode::ServiceFailure,
    }
}

fn key_failure(error: KeyError) -> http::AgentFailure {
    match error {
        KeyError::InvalidInput | KeyError::InvalidFormat | KeyError::AlgorithmMismatch => {
            http::AgentFailure::BadRequest
        }
        KeyError::TooLarge => http::AgentFailure::TooLarge,
        KeyError::NotFound | KeyError::Expired | KeyError::Conflict => http::AgentFailure::Denied,
        _ => http::AgentFailure::Unavailable,
    }
}

async fn keys_handler(
    request: HyperRequest,
    service: Arc<AgentService>,
) -> HyperResponse {
    let ip = source_ip(&request);
    let grant = match authenticate(&request, &service, ip).await {
        Ok(grant) => grant,
        Err(failure) => return failure.into_response(),
    };
    let started = Instant::now();
    match keys_inner(&request, &service, &grant, ip, started).await {
        Ok(value) => http::success_response(value),
        Err(failure) => failure.into_response(),
    }
}

async fn keys_inner(
    request: &HyperRequest,
    service: &AgentService,
    grant: &AuthenticatedCredential,
    ip: Option<std::net::IpAddr>,
    started: Instant,
) -> Result<Value, http::AgentFailure> {
    http::reject_query::<http::NoQuery>(request)?;
    if !grant.has_scope(Scopes::LIST_KEYS) || !grant.has_scope(Scopes::SIGN) {
        return Err(deny(service, grant, AuditObject::Credential(grant.ak_id()), ip).await);
    }
    let session = service.vault.clone();
    let all = match tokio::task::spawn_blocking(move || session.with_store(|store| store.list_keys()))
        .await
    {
        Ok(Ok(keys)) => keys,
        Ok(Err(VaultAccessError::Locked(state))) => {
            let _ = write_sign_log(
                service,
                started,
                grant.client_id(),
                None,
                Outcome::Error,
                Some(vault_reason(state)),
                ip,
                None,
            )
            .await;
            return Err(http::AgentFailure::VaultLocked);
        }
        Ok(Err(VaultAccessError::Key(_))) | Err(_) => return Err(http::AgentFailure::Unavailable),
    };
    let manager = service.credentials().await?;
    let (now_secs, _) = now()?;
    let keys: Vec<Value> = all
        .into_iter()
        .filter(|key| key.expires.is_none_or(|deadline| now_secs < deadline))
        .filter(|key| manager.check_sign_access(grant, key.id).is_ok())
        .map(|key| {
            json!({
                "key_id": key.id.to_hex(),
                "algorithm": key.algorithm.name(),
                "public_key_blob": http::b64url(&key.public_key),
                "comment": key.comment,
            })
        })
        .collect();
    Ok(json!({ "keys": keys }))
}

async fn bindings_handler(
    request: HyperRequest,
    service: Arc<AgentService>,
) -> HyperResponse {
    let ip = source_ip(&request);
    let grant = match authenticate(&request, &service, ip).await {
        Ok(grant) => grant,
        Err(failure) => return failure.into_response(),
    };
    match bindings_inner(request, &service, &grant, ip).await {
        Ok(value) => http::success_response(value),
        Err(failure) => failure.into_response(),
    }
}

async fn bindings_inner(
    mut request: HyperRequest,
    service: &AgentService,
    grant: &AuthenticatedCredential,
    ip: Option<std::net::IpAddr>,
) -> Result<Value, http::AgentFailure> {
    let credential_object = AuditObject::Credential(grant.ak_id());
    if !grant.has_scope(Scopes::SIGN) {
        return Err(deny(service, grant, credential_object, ip).await);
    }
    let mut body = http::read_json_object(&mut request).await?;
    let host_key = http::take_blob(&mut body, "host_key_blob", MAX_KEY_OR_SIGNATURE_BLOB)?;
    let session_id = http::take_blob(&mut body, "ssh_session_id", MAX_BLOB)?;
    let host_signature = http::take_blob(&mut body, "host_signature", MAX_KEY_OR_SIGNATURE_BLOB)?;
    let is_forwarding = http::take_bool(&mut body, "is_forwarding")?;
    http::ensure_empty(&body)?;
    match protocol::parse_public_key_blob(&host_key) {
        Ok(_) => {}
        Err(protocol::ProtocolError::UnsupportedAlgorithm) => {
            return Err(deny(service, grant, credential_object, ip).await);
        }
        Err(_) => return Err(http::AgentFailure::BadRequest),
    }
    if is_forwarding {
        return Err(deny(service, grant, credential_object, ip).await);
    }
    match protocol::verify_host_binding(&host_key, &session_id, &host_signature) {
        Ok(true) => {}
        Ok(false) | Err(protocol::ProtocolError::UnsupportedAlgorithm)
        | Err(protocol::ProtocolError::Mismatch) => {
            return Err(deny(service, grant, credential_object, ip).await);
        }
        Err(protocol::ProtocolError::Malformed) => return Err(http::AgentFailure::BadRequest),
    }
    let (now_secs, _) = now()?;
    let created = match service
        .bindings
        .create(&grant_key(grant), session_id, host_key, now_secs)
    {
        Ok(created) => created,
        Err(BindingError::Replay) => {
            let _ = deny(service, grant, credential_object, ip).await;
            return Err(http::AgentFailure::Replay);
        }
        Err(BindingError::Denied) => {
            return Err(deny(service, grant, credential_object, ip).await);
        }
        Err(BindingError::Unavailable) => return Err(http::AgentFailure::Unavailable),
    };
    Ok(json!({
        "binding_id": created.id,
        "expires_at": created.expires_at,
    }))
}

struct SigningAccess {
    users: Arc<crate::users::Users>,
    access: Arc<crate::users::Access>,
}

async fn sign_handler(request: HyperRequest, service: Arc<AgentService>, context: SigningAccess) -> HyperResponse {
    let ip = source_ip(&request);
    let grant = match authenticate(&request, &service, ip).await {
        Ok(grant) => grant,
        Err(failure) => return failure.into_response(),
    };
    let started = Instant::now();
    let snapshot = SignClientSnapshot {
        client_id: grant.client_id(),
        ak_id: grant.ak_id(),
        label: grant.label().to_owned(),
        notify: grant.notify().clone(),
    };
    let (result, event) = sign_inner(request, &service, &grant, ip, started, context).await;
    if let Some(event) = event {
        if let Ok((_, occurred_at_ms)) = now() {
            let facts = SignNotificationFacts {
                client_id: snapshot.client_id,
                ak_id: snapshot.ak_id,
                client_label: snapshot.label,
                key_id: event.key_id,
                key_comment: event.key_comment,
                signing_mode: event.signing_mode,
                outcome: event.outcome,
                reason_code: event.reason_code,
                source_ip: ip,
                occurred_at_ms,
                client_notify: snapshot.notify,
            };
            let storage = service.storage.clone();
            tokio::spawn(async move {
                dispatch_sign_notification(
                    storage.notifications.get(),
                    storage.alarms.get(),
                    facts,
                )
                .await;
            });
        }
    }
    match result {
        Ok(value) => http::success_response(value),
        Err(failure) => failure.into_response(),
    }
}

struct SignClientSnapshot {
    client_id: ClientId,
    ak_id: crate::client_credentials::AkId,
    label: String,
    notify: crate::notification::NotificationSetting,
}

struct SignNotificationEvent {
    outcome: Outcome,
    reason_code: Option<ReasonCode>,
    key_id: Option<KeyId>,
    key_comment: Option<String>,
    signing_mode: Option<SigningMode>,
}

impl SignNotificationEvent {
    fn new() -> Self {
        Self {
            outcome: Outcome::Error,
            reason_code: None,
            key_id: None,
            key_comment: None,
            signing_mode: None,
        }
    }

    fn denied(&mut self, key_id: Option<KeyId>, signing_mode: SigningMode) {
        self.outcome = Outcome::Denied;
        self.reason_code = Some(ReasonCode::AccessDenied);
        if key_id.is_some() {
            self.key_id = key_id;
        }
        self.signing_mode = Some(signing_mode);
    }

    fn error(&mut self, reason: Option<ReasonCode>, signing_mode: SigningMode) {
        self.outcome = Outcome::Error;
        self.reason_code = reason;
        self.signing_mode = Some(signing_mode);
    }
}

async fn sign_denied(
    event: &mut SignNotificationEvent,
    service: &AgentService,
    grant: &AuthenticatedCredential,
    ip: Option<std::net::IpAddr>,
    started: Instant,
    key_id: Option<KeyId>,
    object: AuditObject,
    signing_mode: SigningMode,
) -> http::AgentFailure {
    event.denied(key_id, signing_mode);
    let _ = write_sign_log(
        service,
        started,
        grant.client_id(),
        key_id,
        Outcome::Denied,
        Some(ReasonCode::AccessDenied),
        ip,
        Some(signing_mode),
    )
    .await;
    deny(service, grant, object, ip).await
}

async fn sign_inner(
    request: HyperRequest,
    service: &AgentService,
    grant: &AuthenticatedCredential,
    ip: Option<std::net::IpAddr>,
    started: Instant,
    context: SigningAccess,
) -> (Result<Value, http::AgentFailure>, Option<SignNotificationEvent>) {
    let mut event = SignNotificationEvent::new();
    let result = sign_attempt(request, service, grant, ip, started, context, &mut event).await;
    if result.is_ok() {
        event.outcome = Outcome::Success;
        event.reason_code = None;
    }
    (result, Some(event))
}

async fn sign_attempt(
    mut request: HyperRequest,
    service: &AgentService,
    grant: &AuthenticatedCredential,
    ip: Option<std::net::IpAddr>,
    started: Instant,
    context: SigningAccess,
    event: &mut SignNotificationEvent,
) -> Result<Value, http::AgentFailure> {
    let credential_object = AuditObject::Credential(grant.ak_id());
    let mut body = http::read_json_object(&mut request).await?;
    let binding_id = match body.remove("binding_id") {
        None => None,
        Some(value) => {
            let text = value.as_str().ok_or(http::AgentFailure::BadRequest)?;
            if text.is_empty() || text.len() > MAX_BINDING_ID {
                return Err(http::AgentFailure::BadRequest);
            }
            Some(text.to_owned())
        }
    };
    let signing_mode = if binding_id.is_some() {
        SigningMode::Bound
    } else {
        SigningMode::Unbound
    };
    event.signing_mode = Some(signing_mode);
    if !grant.has_scope(Scopes::SIGN)
        || (signing_mode == SigningMode::Unbound && !grant.has_scope(Scopes::SIGN_UNBOUND))
    {
        return Err(sign_denied(
            event,
            service,
            grant,
            ip,
            started,
            None,
            credential_object,
            signing_mode,
        )
        .await);
    }
    let public_key_blob =
        http::take_blob(&mut body, "public_key_blob", MAX_KEY_OR_SIGNATURE_BLOB)?;
    let data = http::take_blob(&mut body, "data", MAX_SIGN_DATA)?;
    let flags = http::take_u32(&mut body, "flags")?;
    http::ensure_empty(&body)?;
    if binding_id
        .as_deref()
        .is_some_and(|id| BindingStore::decode_id(id).is_none())
    {
        return Err(http::AgentFailure::BadRequest);
    }
    let sign_algorithm = match protocol::parse_user_key_algorithm(&public_key_blob) {
        Ok(algorithm) => protocol::signature_algorithm(algorithm, flags)
            .ok_or(http::AgentFailure::BadRequest)?,
        Err(protocol::ProtocolError::UnsupportedAlgorithm) => {
            return Err(sign_denied(
                event,
                service,
                grant,
                ip,
                started,
                None,
                credential_object,
                signing_mode,
            )
            .await);
        }
        Err(_) => return Err(http::AgentFailure::BadRequest),
    };
    let (now_secs, _) = now()?;
    let binding = match binding_id.as_deref() {
        Some(binding_id) => match service
            .bindings
            .session_and_host(binding_id, &grant_key(grant), now_secs)
        {
            Ok(value) => Some(value),
            Err(BindingError::Denied) => {
                return Err(sign_denied(
                    event,
                    service,
                    grant,
                    ip,
                    started,
                    None,
                    credential_object,
                    signing_mode,
                )
                .await);
            }
            Err(_) => return Err(http::AgentFailure::Unavailable),
        },
        None => None,
    };
    let expected_host_key = binding.as_ref().map(|(_, host_key)| host_key.as_slice());
    let login = match protocol::parse_login_data(
        &data,
        expected_host_key,
        &public_key_blob,
        sign_algorithm,
    ) {
        Ok(login) => login,
        Err(protocol::ProtocolError::Malformed) => return Err(http::AgentFailure::BadRequest),
        Err(_) => {
            return Err(sign_denied(
                event,
                service,
                grant,
                ip,
                started,
                None,
                credential_object,
                signing_mode,
            )
            .await);
        }
    };
    if let Some((session_id, _)) = &binding {
        if login.session_id != session_id.as_slice() {
            return Err(sign_denied(
                event,
                service,
                grant,
                ip,
                started,
                None,
                credential_object,
                signing_mode,
            )
            .await);
        }
    }

    let session = service.vault.clone();
    let all_keys = match tokio::task::spawn_blocking(move || {
        session.with_store(|store| store.list_keys())
    })
    .await
    {
        Ok(Ok(keys)) => keys,
        Ok(Err(VaultAccessError::Locked(state))) => {
            event.error(Some(vault_reason(state)), signing_mode);
            let _ = write_sign_log(
                service,
                started,
                grant.client_id(),
                None,
                Outcome::Error,
                Some(vault_reason(state)),
                ip,
                Some(signing_mode),
            )
            .await;
            return Err(http::AgentFailure::VaultLocked);
        }
        Ok(Err(VaultAccessError::Key(_))) => {
            event.error(Some(ReasonCode::ServiceFailure), signing_mode);
            let _ = write_sign_log(
                service,
                started,
                grant.client_id(),
                None,
                Outcome::Error,
                Some(ReasonCode::ServiceFailure),
                ip,
                Some(signing_mode),
            )
            .await;
            return Err(http::AgentFailure::Unavailable);
        }
        Err(_) => return Err(http::AgentFailure::Unavailable),
    };
    if !all_keys.is_empty() && login.public_key_blob.is_empty() {
        return Err(http::AgentFailure::BadRequest);
    }
    let mut matches = all_keys
        .into_iter()
        .filter(|key| key.public_key.as_slice() == login.public_key_blob);
    let Some(key) = matches.next() else {
        return Err(sign_denied(
            event,
            service,
            grant,
            ip,
            started,
            None,
            credential_object,
            signing_mode,
        )
        .await);
    };
    if matches.next().is_some() || key.algorithm != login.algorithm {
        return Err(sign_denied(
            event,
            service,
            grant,
            ip,
            started,
            None,
            credential_object,
            signing_mode,
        )
        .await);
    }
    let key_id = key.id;
    event.key_id = Some(key_id);
    event.key_comment = key.comment.clone();
    if key.expires.is_some_and(|deadline| now_secs >= deadline) {
        return Err(sign_denied(
            event,
            service,
            grant,
            ip,
            started,
            Some(key_id),
            AuditObject::Key(key_id),
            signing_mode,
        )
        .await);
    }
    context.users.recheck(&context.access).await.map_err(|status| match status.as_u16() {
        403 => http::AgentFailure::Denied,
        423 => http::AgentFailure::VaultLocked,
        _ => http::AgentFailure::Unavailable,
    })?;
    let manager = service.credentials().await?;
    if manager.check_sign_access(grant, key_id).is_err() {
        return Err(sign_denied(
            event,
            service,
            grant,
            ip,
            started,
            Some(key_id),
            AuditObject::Key(key_id),
            signing_mode,
        )
        .await);
    }
    drop(login);

    let mut lease = match binding_id.as_deref() {
        Some(binding_id) => match service.bindings.begin_sign(
            binding_id,
            &grant_key(grant),
            key_id,
            &data,
            now_secs,
        ) {
            Ok(lease) => Some(lease),
            Err(LeaseError::Replay) => {
                event.denied(Some(key_id), signing_mode);
                let _ = write_sign_log(
                    service,
                    started,
                    grant.client_id(),
                    Some(key_id),
                    Outcome::Denied,
                    Some(ReasonCode::AccessDenied),
                    ip,
                    Some(signing_mode),
                )
                .await;
                let _ = audit_event(
                    service,
                    AuditEvent {
                        actor: AuditActor::Client(grant.client_id()),
                        action: AuditAction::AuthorizationDenied,
                        object: Some(AuditObject::Key(key_id)),
                        source_ip: ip,
                    },
                )
                .await;
                return Err(http::AgentFailure::Replay);
            }
            Err(LeaseError::Denied) => {
                return Err(sign_denied(
                    event,
                    service,
                    grant,
                    ip,
                    started,
                    Some(key_id),
                    AuditObject::Key(key_id),
                    signing_mode,
                )
                .await);
            }
            Err(LeaseError::Unavailable) => return Err(http::AgentFailure::Unavailable),
        },
        None => None,
    };

    let vault = service.vault.clone();
    let access = context.access.clone();
    let current = grant.clone();
    let signed = tokio::task::spawn_blocking(move || {
        vault.with_store(|store| {
            let manager = access.user.storage.initialized_credentials().ok_or(KeyError::VaultBusy)?;
            if !access.valid() || manager.check_sign_access(&current, key_id).is_err() {
                return Err(KeyError::Conflict);
            }
            store.sign(key_id, sign_algorithm, &data)
        })
    })
    .await
    .map_err(|_| http::AgentFailure::Unavailable)?;
    let signature = match signed {
        Ok(signature) => signature,
        Err(error) => {
            if let Some(lease) = lease.take() {
                service.bindings.release_unexecuted(lease);
            }
            let failure = match error {
                VaultAccessError::Locked(state) => {
                    event.error(Some(vault_reason(state)), signing_mode);
                    let _ = write_sign_log(
                        service,
                        started,
                        grant.client_id(),
                        Some(key_id),
                        Outcome::Error,
                        Some(vault_reason(state)),
                        ip,
                        Some(signing_mode),
                    )
                    .await;
                    return Err(http::AgentFailure::VaultLocked);
                }
                VaultAccessError::Key(error) => {
                    event.error(Some(ReasonCode::ServiceFailure), signing_mode);
                    let _ = write_sign_log(
                        service,
                        started,
                        grant.client_id(),
                        Some(key_id),
                        Outcome::Error,
                        Some(ReasonCode::ServiceFailure),
                        ip,
                        Some(signing_mode),
                    )
                    .await;
                    key_failure(error)
                }
            };
            return Err(failure);
        }
    };
    // Once a signature exists it must never be produced again for this binding/data.
    if let Some(lease) = lease.take() {
        service.bindings.commit_executed(lease);
    }

    if !write_sign_log(
        service,
        started,
        grant.client_id(),
        Some(key_id),
        Outcome::Success,
        None,
        ip,
        Some(signing_mode),
    )
    .await
    {
        event.error(Some(ReasonCode::ServiceFailure), signing_mode);
        let _ = audit_event(
            service,
            AuditEvent {
                actor: AuditActor::Client(grant.client_id()),
                action: AuditAction::SignFailed,
                object: Some(AuditObject::Key(key_id)),
                source_ip: ip,
            },
        )
        .await;
        return Err(http::AgentFailure::Unavailable);
    }
    let audited = audit_event(
        service,
        AuditEvent {
            actor: AuditActor::Client(grant.client_id()),
            action: AuditAction::SignSucceeded,
            object: Some(AuditObject::Key(key_id)),
            source_ip: ip,
        },
    )
    .await;
    if !audited {
        event.error(Some(ReasonCode::ServiceFailure), signing_mode);
        return Err(http::AgentFailure::Unavailable);
    }
    Ok(json!({ "signature_blob": http::b64url(&signature.0) }))
}
impl AgentService {
    pub(crate) fn new(storage: Arc<ServiceStorage>, vault: Arc<VaultSession>) -> Arc<Self> {
        Arc::new(Self {
            storage,
            vault,
            bindings: BindingStore::new(),
        })
    }

    pub(crate) fn invalidate(&self) -> Result<(), ::http::StatusCode> {
        self.bindings
            .clear()
            .map_err(|_| ::http::StatusCode::SERVICE_UNAVAILABLE)
    }
}

pub(crate) fn register(server: &mut HyperHttpServer, users: Arc<crate::users::Users>) {
    for (route, method) in [
        (KEYS_ROUTE, Method::GET),
        (BINDINGS_ROUTE, Method::POST),
        (SIGN_ROUTE, Method::POST),
    ] {
        let users = users.clone();
        server.serve(route, method, move |request| {
            let users = users.clone();
            async move {
                use http::AgentFailure;
                let id = http::parse_bearer(&request)
                    .ok()
                    .and_then(|key| client_credentials::parse_token(&key).ok().map(|(id, _)| id));
                let access = match users.agent(id).await {
                    Ok(access) => access,
                    Err(status) => {
                        return Ok(match status.as_u16() {
                            401 => AgentFailure::AuthFailed,
                            403 => AgentFailure::Denied,
                            423 => AgentFailure::VaultLocked,
                            _ => AgentFailure::Unavailable,
                        }
                        .into_response());
                    }
                };
                let service = access.user.agent.clone();
                Ok(match route {
                    KEYS_ROUTE => keys_handler(request, service).await,
                    BINDINGS_ROUTE => bindings_handler(request, service).await,
                    _ => {
                        sign_handler(
                            request,
                            service,
                            SigningAccess {
                                users,
                                access: Arc::new(access),
                            },
                        )
                        .await
                    }
                })
            }
        });
    }
}
