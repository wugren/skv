//! Bind the reusable channel to the same login authority and Vault as HTTP.
use std::sync::Arc;

use http::{HeaderMap, HeaderValue, header};
use serde_json::Value;
use skv_server::account::{AdminAuthError, AdminAuthenticator, AdminIdentity};
use tls_server::{Handler, Limits, Response, Server, TransferResponse};
use tokio::net::TcpStream;
use tokio_tungstenite::WebSocketStream;
use zeroize::Zeroizing;

use super::keys::private::Operation;
use crate::{
    key_management::{LocalSecret, VaultSession, VaultUnlockOperation},
    storage::ServiceStorage,
};

#[derive(Clone)]
pub(crate) struct Channel {
    server: Server,
    operations: Operations,
}

#[derive(Clone)]
struct Operations {
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
}

impl Channel {
    pub(super) fn new(
        auth: Arc<AdminAuthenticator>,
        storage: Arc<ServiceStorage>,
        vault: Arc<VaultSession>,
    ) -> Result<Self, AdminAuthError> {
        let signer = auth.clone();
        let server = Server::new(
            auth.proof_public_key(),
            move |message| signer.sign_proof(message),
            Limits::default(),
        ).map_err(|_| AdminAuthError::Unavailable)?;
        Ok(Self { server, operations: Operations { auth, storage, vault } })
    }

    pub(crate) async fn serve(self, ws: WebSocketStream<TcpStream>) {
        // Errors close this connection only. Never log peer data or authentication material.
        let _ = self.server.serve(ws, self.operations).await;
    }
}

fn failure(status: u16) -> Response {
    Response { status, data: Value::Null }
}

impl Operations {
    async fn identity(&self, bearer: &str) -> Result<AdminIdentity, Response> {
        let mut headers = HeaderMap::new();
        let mut value = HeaderValue::from_str(bearer).map_err(|_| failure(401))?;
        value.set_sensitive(true);
        headers.insert(header::AUTHORIZATION, value);
        self.auth.authenticate(&headers).await.map_err(|error| match error {
            AdminAuthError::Unavailable => failure(503),
            _ => failure(401),
        })
    }
}

enum Grant {
    Unlock(AdminIdentity, VaultUnlockOperation),
    Backup(Zeroizing<String>),
    Restore(Zeroizing<String>),
    Private(Operation, Zeroizing<String>),
}

static RESTORE_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn json_result(result: Result<Value, (http::StatusCode, Value)>) -> Response {
    match result {
        Ok(data) => Response { status: 200, data },
        Err((status, data)) => Response { status: status.as_u16(), data },
    }
}

#[async_trait::async_trait]
impl Handler for Operations {
    type Session = Zeroizing<String>;
    type Grant = Grant;

    async fn authenticate(&self, token: &str) -> Result<Self::Session, Response> {
        if token.is_empty() || token.bytes().any(|c| !c.is_ascii_graphic()) {
            return Err(failure(401));
        }
        let bearer = Zeroizing::new(format!("Bearer {token}"));
        self.identity(&bearer).await?;
        Ok(bearer)
    }

    async fn authorize(&self, session: &Self::Session, op: &str) -> Result<Self::Grant, Response> {
        let identity = self.identity(session).await?;
        let operation = match op {
            "vault.unlock" => VaultUnlockOperation::Unlock,
            "vault.initialize" => VaultUnlockOperation::Initialize,
            _ => return Err(failure(403)),
        };
        Ok(Grant::Unlock(identity, operation))
    }

    async fn handle(&self, grant: Self::Grant, _op: &str, payload: Value) -> Response {
        let Value::String(text) = payload else {
            return failure(400);
        };
        let mut text = Zeroizing::new(text);
        let Grant::Unlock(identity, operation) = grant else {
            return failure(403);
        };
        if !(1..=1024).contains(&text.len())
            || (operation == VaultUnlockOperation::Initialize
                && !super::vault::valid_new_passphrase(&text))
        {
            return failure(400);
        }
        let secret = LocalSecret::new(std::mem::take(&mut *text).into_bytes());
        json_result(super::vault::submit(identity, &self.storage, &self.vault, operation, secret).await)
    }

    async fn authorize_transfer(
        &self,
        session: &Self::Session,
        op: &str,
        meta: usize,
        bytes: usize,
    ) -> Result<Grant, Response> {
        self.identity(session).await?;
        match op {
            "vault.backup.v2" if meta > 0 && bytes == 0 => Ok(Grant::Backup(session.clone())),
            "vault.restore" if meta > 0 && bytes > 0 => Ok(Grant::Restore(session.clone())),
            "vault.backup.v2" | "vault.restore" => Err(failure(400)),
            "key.import" | "key.private_view" => {
                let operation = if op == "key.import" { Operation::Import } else { Operation::View };
                operation.check(meta, bytes).map_err(failure)?;
                Ok(Grant::Private(operation, session.clone()))
            }
            _ => Err(failure(403)),
        }
    }

    async fn transfer(
        &self,
        grant: Grant,
        _op: &str,
        mut meta: Zeroizing<Vec<u8>>,
        bytes: Zeroizing<Vec<u8>>,
    ) -> TransferResponse {
        use TransferResponse::{Bytes, Json};
        if let Grant::Private(operation, session) = grant {
            let request = match operation.confirm(&self.vault, meta, bytes).await {
                Ok(request) => request,
                Err(error) => return Json(json_result(Err(error))),
            };
            // A session can expire while waiting for the password KDF.
            let identity = match self.identity(&session).await {
                Ok(identity) => identity,
                Err(error) => return Json(error),
            };
            return request.execute(self.vault.clone(), &self.storage.audit, &identity)
                .await.unwrap_or_else(|error| Json(json_result(Err(error))));
        }
        match grant {
            Grant::Backup(session) => {
                let confirmed = match super::vault::confirm_backup(&self.vault, meta).await {
                    Ok(confirmed) => confirmed,
                    Err(error) => return Json(json_result(Err(error))),
                };
                let identity = match self.identity(&session).await {
                    Ok(identity) => identity,
                    Err(error) => return Json(error),
                };
                match super::vault::backup(identity, &self.storage, &self.vault, confirmed).await {
                    Ok(package) => Bytes(package),
                    Err(error) => Json(json_result(Err(error))),
                }
            }
            Grant::Restore(session) => {
                if std::str::from_utf8(&meta).is_err() {
                    return Json(failure(400));
                }
                let secret = LocalSecret::new(std::mem::take(&mut *meta));
                // Only complete uploads may wait here. A queued session can expire while waiting.
                let _guard = RESTORE_GATE.lock().await;
                let identity = match self.identity(&session).await {
                    Ok(identity) => identity,
                    Err(error) => return Json(error),
                };
                Json(json_result(super::vault::restore(
                    identity, &self.storage, &self.vault, secret, bytes,
                ).await))
            }
            Grant::Unlock(..) | Grant::Private(..) => Json(failure(403)),
        }
    }
}
