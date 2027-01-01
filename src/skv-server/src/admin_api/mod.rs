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
        self, AdminAuthError, AdminAuthenticator, AdminIdentity,
        AdminLoginRateLimitConfig,
    },
};

#[cfg(test)]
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

#[cfg(test)]
pub(crate) fn register(
    server: &mut HyperHttpServer,
    config: account::AdminAccountConfig,
    limits: AdminLoginRateLimitConfig,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    runtime: RuntimeInfo,
) -> Result<Channel, AdminAuthError> {
    let listener = Arc::new(login::LoginAudit::new(storage.clone()));
    let auth = Arc::new(account::register_with_login_listener(server, config, limits, listener)?);
    register_routes(server, auth, crate::users::Users::single(storage,vault), runtime)
}

pub(crate) fn personal(
    server: &mut HyperHttpServer,
    authentication: crate::Authentication,
    limits: AdminLoginRateLimitConfig,
    users: Arc<crate::users::Users>,
    runtime: RuntimeInfo,
) -> Result<(Channel, [u8; 65]), AdminAuthError> {
    let listener = Arc::new(login::PersonalLogin(users.clone()));
    let auth = Arc::new(match authentication {
        crate::Authentication::Local(config) => {
            account::register_with_login_listener(server, config, limits, listener)?
        }
        crate::Authentication::App(app) => account::register_app(server, app, limits, listener)?,
    });
    let pin = auth.proof_public_key();
    let _ = users.auth.set(Arc::downgrade(&auth));
    Ok((register_routes(server, auth, users, runtime)?, pin))
}

struct Routes<'a> {
    server: &'a mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    users: Arc<crate::users::Users>,
}

impl Routes<'_> {
    fn serve<F, Fut>(&mut self, path: &str, method: http::Method, handler: F)
    where
        F: Fn(HyperRequest, Arc<AdminAuthenticator>, Arc<crate::users::User>) -> Fut
            + Send
            + Sync
            + 'static,
        Fut: std::future::Future<Output = HttpResult<HyperResponse>> + Send + 'static,
    {
        use sfo_http::http_server::HttpServer;
        let auth = self.auth.clone();
        let users = self.users.clone();
        let handler = Arc::new(handler);
        let update = path.contains("/client-credentials") && method != http::Method::GET;
        self.server.serve(path, method, move |request| {
            let (auth, users, handler) = (auth.clone(), users.clone(), handler.clone());
            async move {
                let identity = match authenticate(&request, &auth).await {
                    Ok(value) => value,
                    Err(status) => return response(Err(status)),
                };
                let name = identity.subject();
                let access = match users.access(name).await {
                    Ok(access) => access,
                    Err(status) => return response(Err(status)),
                };
                let result = handler(request, auth, access.user.clone()).await;
                if update && users.reindex(name, &access.user).await.is_err() {
                    return response(Err(StatusCode::SERVICE_UNAVAILABLE));
                }
                result
            }
        });
    }
}

fn register_routes(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    users: Arc<crate::users::Users>,
    runtime: RuntimeInfo,
) -> Result<Channel, AdminAuthError> {
    use sfo_http::http_server::HttpServer;
    let mut routes = Routes {
        server,
        auth: auth.clone(),
        users: users.clone(),
    };
    query::register(&mut routes);
    sign_logs::register(&mut routes);
    keys::register(&mut routes);
    vault::register(&mut routes);
    client_credentials::register(&mut routes);
    overview::register(&mut routes, runtime);
    notifications::register(&mut routes);
    alarms::register(&mut routes);
    let channel = Channel::new(auth.clone(), users.clone())?;
    crate::agent_api::register(server, users.clone());
    server.serve(
        "/api/admin/v1/vault/lock",
        http::Method::POST,
        move |request| {
            let auth = auth.clone();
            let users = users.clone();
            async move {
                let identity = match authenticate(&request, &auth).await {
                    Ok(id) => id,
                    Err(status) => return response(Err(status)),
                };
                match users.lock(identity.subject()).await {
                    Ok(()) => response(Ok(json!({"state":"locked"}))),
                    Err(StatusCode::ACCEPTED) => {
                        reply(StatusCode::ACCEPTED, json!({"state":"locking"}))
                    }
                    Err(status) => response(Err(status)),
                }
            }
        },
    );
    Ok(channel)
}
