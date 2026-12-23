//! Shared administrator authentication, key management, read-only queries and login audit delivery.

mod alarms;
mod channel;
pub(crate) use channel::Channel;
mod client_credentials;
mod keys;
mod login;
mod notifications;
mod overview;
mod query;
mod sign_logs;
mod vault;

use std::sync::Arc;

use http::{HeaderMap, HeaderValue, StatusCode, header};
use serde_json::{Value, json};
use sfo_http::{
    errors::HttpResult,
    http_server::{Request, Response},
    hyper_server::{HyperRequest, HyperResponse},
};
use skv_server::{
    HyperHttpServer,
    account::{
        self, AdminAccountConfig, AdminAuthError, AdminAuthenticator, AdminIdentity,
        AdminLoginRateLimitConfig,
    },
};

use crate::{key_management::VaultSession, storage::ServiceStorage};

pub(crate) struct RuntimeInfo {
    pub(crate) version: &'static str,
    pub(crate) environment: Option<String>,
    pub(crate) region: Option<String>,
    pub(crate) pid: u32,
    pub(crate) started_at_ms: i64,
    pub(crate) listener_address: String,
    pub(crate) signing_events_connected: bool,
}

async fn authenticate(request: &HyperRequest, auth: &AdminAuthenticator) -> Result<AdminIdentity, StatusCode> {
    let values = request.header_all(header::AUTHORIZATION);
    let [value] = values.as_slice() else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    let mut headers = HeaderMap::new();
    headers.insert(header::AUTHORIZATION, value.clone());
    auth.authenticate(&headers)
        .await
        .map_err(|error| match error {
            AdminAuthError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
            _ => StatusCode::UNAUTHORIZED,
        })
}

fn reply(status: StatusCode, body: Value) -> HttpResult<HyperResponse> {
    let mut response = HyperResponse::new(status);
    response.insert_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.set_content_type("application/json")?;
    response.set_body(body.to_string().into_bytes());
    Ok(response)
}

fn response(result: Result<Value, StatusCode>) -> HttpResult<HyperResponse> {
    match result {
        Ok(value) => reply(StatusCode::OK, value),
        Err(status) => reply(status, json!({"error": status.canonical_reason()})),
    }
}

pub(super) fn response_with(status: StatusCode, body: Value) -> HttpResult<HyperResponse> {
    reply(status, body)
}

pub(crate) fn register(
    server: &mut HyperHttpServer,
    config: AdminAccountConfig,
    limits: AdminLoginRateLimitConfig,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    runtime: RuntimeInfo,
) -> Result<Channel, AdminAuthError> {
    let listener = Arc::new(login::LoginAudit::new(storage.clone()));
    let auth = Arc::new(account::register_with_login_listener(server, config, limits, listener)?);
    register_routes(server, auth, storage, vault, runtime)
}

pub(crate) fn register_app(
    server: &mut HyperHttpServer,
    app: Arc<account::AppRuntime>,
    limits: AdminLoginRateLimitConfig,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    runtime: RuntimeInfo,
) -> Result<(Channel, [u8; 65]), AdminAuthError> {
    let listener = Arc::new(login::LoginAudit::new(storage.clone()));
    let auth = Arc::new(account::register_app(server, app, limits, listener)?);
    let pin = auth.proof_public_key();
    Ok((register_routes(server, auth, storage, vault, runtime)?, pin))
}

fn register_routes(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    runtime: RuntimeInfo,
) -> Result<Channel, AdminAuthError> {
    query::register(server, auth.clone(), storage.audit.clone());
    sign_logs::register(server, auth.clone(), storage.clone());
    keys::register(server, auth.clone(), storage.clone(), vault.clone());
    vault::register(server, auth.clone(), vault.clone());
    client_credentials::register(server, auth.clone(), storage.clone(), vault.clone());
    overview::register(
        server,
        auth.clone(),
        storage.clone(),
        vault.clone(),
        runtime,
    );
    let channel = Channel::new(auth.clone(), storage.clone(), vault.clone())?;
    notifications::register(server, auth.clone(), storage.clone());
    alarms::register(server, auth, storage.clone());
    crate::agent_api::register(server, storage, vault);
    Ok(channel)
}
