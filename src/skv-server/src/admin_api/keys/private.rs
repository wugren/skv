//! Private material travels only in authenticated binary transfers.
use std::sync::Arc;

use http::StatusCode;
use serde::Deserialize;
use skv_server::account::AdminIdentity;
use tls_server::{Response, TransferResponse};
use zeroize::Zeroizing;

use super::{
    Failure, access_failure, clock, completed_failure, failure, key_json, locked_failure,
    managed_metadata, record_audit,
};
use crate::{
    audit::AuditAction,
    key_management::{
        KeyError, KeyId, LocalSecret, NewManagedKeyMetadata, VaultAccessError, VaultSession,
        VaultUnlockError,
    },
    storage::SharedAudit,
};

#[derive(Clone, Copy)]
pub(in crate::admin_api) enum Operation {
    Import,
    View,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    passphrase: Zeroizing<String>,
    comment: Option<String>,
    purpose: Option<String>,
    expires_at: Option<i64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct View {
    passphrase: Zeroizing<String>,
    key_id: String,
}

pub(in crate::admin_api) enum Confirmed {
    Import(NewManagedKeyMetadata, Zeroizing<Vec<u8>>),
    View(KeyId),
}

impl Operation {
    // Reject impossible lengths before the channel reserves upload buffers.
    pub(in crate::admin_api) fn check(self, meta: usize, bytes: usize) -> Result<(), u16> {
        if meta > 32768 || bytes > 16384 {
            return Err(413);
        }
        if meta == 0 || matches!(self, Self::Import) != (bytes != 0) {
            return Err(400);
        }
        Ok(())
    }

    pub(in crate::admin_api) async fn confirm(
        self,
        vault: &Arc<VaultSession>,
        meta: Zeroizing<Vec<u8>>,
        bytes: Zeroizing<Vec<u8>>,
    ) -> Result<Confirmed, Failure> {
        let invalid = || failure(StatusCode::BAD_REQUEST);
        // Serde structs also accept positional arrays. Require a JSON object.
        if meta.iter().find(|c| !c.is_ascii_whitespace()) != Some(&b'{') {
            return Err(invalid());
        }
        let (mut password, request) = match self {
            Self::Import => {
                let body: Import = serde_json::from_slice(&meta).map_err(|_| invalid())?;
                let fields =
                    managed_metadata(body.comment, body.purpose, body.expires_at, clock()?.0)?;
                (body.passphrase, Confirmed::Import(fields, bytes))
            }
            Self::View => {
                let body: View = serde_json::from_slice(&meta).map_err(|_| invalid())?;
                let id = KeyId::parse_hex(&body.key_id).map_err(|_| invalid())?;
                (body.passphrase, Confirmed::View(id))
            }
        };
        drop(meta);
        if !(1..=1024).contains(&password.len()) {
            return Err(invalid());
        }
        let passphrase = LocalSecret::new(std::mem::take(&mut *password).into_bytes());
        let vault = vault.clone();
        tokio::task::spawn_blocking(move || vault.confirm(passphrase))
            .await
            .map_err(|_| failure(StatusCode::SERVICE_UNAVAILABLE))?
            .map_err(|error| match error {
                VaultUnlockError::Conflict(state) => locked_failure(state),
                VaultUnlockError::TooManyAttempts => failure(StatusCode::TOO_MANY_REQUESTS),
                VaultUnlockError::Key(KeyError::InvalidCredential) => invalid(),
                VaultUnlockError::Key(_) => failure(StatusCode::SERVICE_UNAVAILABLE),
            })?;
        Ok(request)
    }
}

impl Confirmed {
    pub(in crate::admin_api) async fn execute(
        self,
        vault: Arc<VaultSession>,
        audit: &SharedAudit,
        identity: &AdminIdentity,
    ) -> Result<TransferResponse, Failure> {
        let unavailable = || failure(StatusCode::SERVICE_UNAVAILABLE);
        match self {
            Self::Import(fields, bytes) => {
                let now = clock()?.0;
                let key = tokio::task::spawn_blocking(move || {
                    vault.with_store(|store| store.import_managed_key(&bytes, fields))
                })
                .await
                .map_err(|_| unavailable())?
                .map_err(access_failure)?;
                if !record_audit(audit, identity, AuditAction::KeyImported, key.id).await {
                    return Err(completed_failure(&key.id.to_hex()));
                }
                Ok(TransferResponse::Json(Response {
                    status: 200,
                    data: key_json(
                        &key,
                        Some(0),
                        now,
                        &crate::notification::NotificationSetting::default(),
                    ),
                }))
            }
            Self::View(id) => {
                let mut text = tokio::task::spawn_blocking(move || {
                    vault.with_store(|store| store.private_openssh(id))
                })
                .await
                .map_err(|_| unavailable())?
                .map_err(|error| match error {
                    VaultAccessError::Locked(_) | VaultAccessError::Key(KeyError::NotFound) => {
                        access_failure(error)
                    }
                    _ => unavailable(),
                })?;
                if !record_audit(audit, identity, AuditAction::KeyPrivateViewed, id).await {
                    return Err(unavailable());
                }
                // The channel takes over zeroization and reauthorizes each chunk.
                Ok(TransferResponse::Bytes(std::mem::take(&mut *text)))
            }
        }
    }
}
