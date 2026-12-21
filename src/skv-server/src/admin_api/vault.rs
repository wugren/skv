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

// Only newly chosen secrets have to meet the policy. Existing secrets must
// remain usable byte-for-byte for unlock, confirmation and restore.
pub(super) fn valid_new_passphrase(text: &str) -> bool {
    text.chars().take(10).count() == 10
        && text.bytes().any(|b| b.is_ascii_uppercase())
        && text.bytes().any(|b| b.is_ascii_lowercase())
        && text.bytes().any(|b| b.is_ascii_digit())
        && text.bytes().any(|b| b.is_ascii_punctuation())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupRequest {
    passphrase: Zeroizing<String>,
    backup_passphrase: Zeroizing<String>,
}

pub(super) struct ConfirmedBackup {
    passphrase: LocalSecret,
    passphrase_bytes: usize,
}

// A restore sends the raw UTF-8 passphrase and package in one transfer.
// Match tls_server::transfer::MAX_UPLOAD, independently of the JSON offer size.
pub(super) fn fits_restore_upload(passphrase_bytes: usize, package_bytes: usize) -> bool {
    passphrase_bytes.saturating_add(package_bytes) <= 48 * 1024 * 1024
}

pub(super) async fn confirm_backup(
    vault: &Arc<VaultSession>,
    meta: Zeroizing<Vec<u8>>,
) -> Result<ConfirmedBackup, Failure> {
    let invalid = || failure(StatusCode::BAD_REQUEST);
    // serde also accepts positional arrays for structs. Require named fields.
    if meta.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(invalid());
    }
    let mut body: BackupRequest = serde_json::from_slice(&meta).map_err(|_| invalid())?;
    drop(meta);
    if !(1..=1024).contains(&body.passphrase.len())
        || !valid_new_passphrase(&body.backup_passphrase)
    {
        return Err(invalid());
    }
    let original = LocalSecret::new(std::mem::take(&mut *body.passphrase).into_bytes());
    let session = vault.clone();
    tokio::task::spawn_blocking(move || session.confirm(original))
        .await
        .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?
        .map_err(|error| match error {
            VaultUnlockError::Conflict(state) => locked_failure(state),
            VaultUnlockError::TooManyAttempts => failure(StatusCode::TOO_MANY_REQUESTS),
            VaultUnlockError::Key(KeyError::InvalidCredential) => invalid(),
            VaultUnlockError::Key(_) => failure(StatusCode::SERVICE_UNAVAILABLE),
        })?;
    let bytes = std::mem::take(&mut *body.backup_passphrase).into_bytes();
    Ok(ConfirmedBackup {
        passphrase_bytes: bytes.len(),
        passphrase: LocalSecret::new(bytes),
    })
}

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
            if matches!(error, KeyError::MemoryProtection) {
                return Err((
                    StatusCode::SERVICE_UNAVAILABLE,
                    json!({"code": "MEMORY_PROTECTION_FAILED"}),
                ));
            }
            Err(failure(vault_status(error)))
        }
    }
}

pub(super) async fn backup(
    identity: AdminIdentity,
    storage: &Arc<ServiceStorage>,
    vault: &Arc<VaultSession>,
    ConfirmedBackup { passphrase, passphrase_bytes }: ConfirmedBackup,
) -> Result<Vec<u8>, Failure> {
    let session = vault.clone();
    let exported = tokio::task::spawn_blocking(move || {
        session.export_keys(ExportSelection::All, passphrase).map_err(access_failure)
    })
    .await
    .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))??;
    if !fits_restore_upload(passphrase_bytes, exported.len()) {
        return Err(failure(StatusCode::PAYLOAD_TOO_LARGE));
    }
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
