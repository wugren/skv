use std::sync::Arc;

use http::{Method, StatusCode};
use zeroize::Zeroizing;
use serde_json::{Value, json};
use sfo_http::{
    errors::HttpResult,
    http_server::HttpServer,
    hyper_server::{HyperHttpServer, HyperRequest, HyperResponse},
};
use skv_server::account::{AdminAuthenticator, AdminIdentity};
use tokio::time::timeout;

use crate::{
    audit::{AuditAction, AuditActor, AuditEvent, AuditObject},
    key_management::{
        ExportSelection, KeyError, KeyInfo, LocalSecret, VaultAccessError, VaultSession, VaultState,
        VaultUnlockError, VaultUnlockOperation,
    },
    storage::{ServiceStorage, SharedAudit, report_storage_error},
};

const STATE_ROUTE: &str = "/api/admin/v1/vault/state";
const AUDIT_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

type Failure = (StatusCode, Value);

fn failure(status: StatusCode) -> Failure {
    (status, json!({"error": status.canonical_reason()}))
}

fn respond(result: Result<Value, Failure>) -> HttpResult<HyperResponse> {
    match result {
        Ok(value) => super::response_with(StatusCode::OK, value),
        Err((status, body)) => super::response_with(status, body),
    }
}

fn vault_status(error: KeyError) -> StatusCode {
    match error {
        KeyError::InvalidInput | KeyError::InvalidFormat | KeyError::InvalidCredential => {
            StatusCode::BAD_REQUEST
        }
        KeyError::NotFound => StatusCode::NOT_FOUND,
        KeyError::Conflict | KeyError::AlreadyExists => StatusCode::CONFLICT,
        KeyError::TooLarge => StatusCode::PAYLOAD_TOO_LARGE,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn locked_failure(state: VaultState) -> Failure {
    let status = StatusCode::from_u16(423).expect("423 is a valid HTTP status");
    (status, json!({"error": "Locked", "state": state.name()}))
}

fn access_failure(error: VaultAccessError) -> Failure {
    match error {
        VaultAccessError::Locked(state) => locked_failure(state),
        VaultAccessError::Key(error) => failure(vault_status(error)),
    }
}

async fn record_audit(
    audit: &SharedAudit,
    identity: &AdminIdentity,
    action: AuditAction,
) -> bool {
    let Some(log) = audit.get() else {
        report_storage_error("vault audit unavailable");
        return false;
    };
    let event = AuditEvent {
        actor: AuditActor::Administrator(identity.subject().to_owned()),
        action,
        object: Some(AuditObject::Vault),
        source_ip: None,
    };
    match timeout(AUDIT_TIMEOUT, log.record(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            report_storage_error("vault audit write failed");
            false
        }
        Err(_) => {
            report_storage_error("vault audit write timed out");
            false
        }
    }
}

async fn state(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    vault: &Arc<VaultSession>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    Ok(json!({"state": vault.state().name()}))
}

pub(super) async fn submit(
    identity: AdminIdentity,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
    operation: VaultUnlockOperation,
    passphrase: LocalSecret,
) -> Result<Value, Failure> {
    let session = vault.clone();
    let result = tokio::task::spawn_blocking(move || session.submit(operation, passphrase))
        .await
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE));
    match result? {
        Ok(state) => {
            if !record_audit(&storage.audit, &identity, AuditAction::VaultUnlocked).await {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({
                        "error": StatusCode::SERVICE_UNAVAILABLE.canonical_reason(),
                        "operation_completed": true,
                        "state": state.name(),
                    }),
                ));
            }
            Ok(json!({"state": state.name()}))
        }
        Err(VaultUnlockError::Conflict(state)) => Err((
            StatusCode::CONFLICT,
            json!({"error": StatusCode::CONFLICT.canonical_reason(), "state": state.name()}),
        )),
        Err(VaultUnlockError::TooManyAttempts) => {
            let _ = record_audit(&storage.audit, &identity, AuditAction::VaultUnlockFailed).await;
            Err(failure(StatusCode::TOO_MANY_REQUESTS))
        }
        Err(VaultUnlockError::Key(error)) => {
            let _ = record_audit(&storage.audit, &identity, AuditAction::VaultUnlockFailed).await;
            Err(failure(vault_status(error)))
        }
    }
}

pub(super) async fn backup(
    identity: AdminIdentity,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
    passphrase: LocalSecret,
) -> Result<Vec<u8>, Failure> {
    let session = vault.clone();
    let exported = tokio::task::spawn_blocking(move || {
        session.export_keys(ExportSelection::All, passphrase).map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;
    if !record_audit(&storage.audit, &identity, AuditAction::VaultBackup).await {
        return Err(failure(StatusCode::SERVICE_UNAVAILABLE));
    }
    Ok(exported)
}

pub(super) async fn restore(
    identity: AdminIdentity,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
    passphrase: LocalSecret,
    bytes: Zeroizing<Vec<u8>>,
) -> Result<Value, Failure> {
    let session = vault.clone();
    let imported = tokio::task::spawn_blocking(move || -> Result<Vec<KeyInfo>, Failure> {
        session
            .with_store(|store| store.import_bundle_bytes(&bytes, passphrase))
            .map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;
    let key_ids: Vec<String> = imported.iter().map(|key| key.id.to_hex()).collect();
    let restored = key_ids.len();
    if !record_audit(&storage.audit, &identity, AuditAction::VaultRestore).await {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": StatusCode::SERVICE_UNAVAILABLE.canonical_reason(),
                "operation_completed": true,
                "restored": restored,
                "key_ids": key_ids,
            }),
        ));
    }
    Ok(json!({"restored": restored, "key_ids": key_ids}))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    vault: Arc<VaultSession>,
) {
    server.serve(STATE_ROUTE, Method::GET, move |request| {
        let auth = auth.clone();
        let vault = vault.clone();
        async move { respond(state(request, &auth, &vault).await) }
    });
}
