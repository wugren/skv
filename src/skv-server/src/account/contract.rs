use std::{
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use http::{HeaderName, header};
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use sfo_account::{
    AccountError, AccountErrorCode, AccountResult, LoginRateLimiter as _, account_err,
};
use sfo_http::{
    errors::HttpResult,
    http_server::{Endpoint, HttpMethod, HttpServer, Request as _},
    hyper_server::{HyperHttpServer, HyperRequest, HyperResponse},
};

use super::{
    AdminIdentity, LoginEvent, LoginEventListener, LoginOutcome,
    manager::{AdminAccountManager, ContractLogin, ContractRefresh},
    proof::b64url_decode_exact,
};

const LOGIN_ROUTE: &str = "/account/login";
const REFRESH_ROUTE: &str = "/account/refresh_session";
const LOGIN_BODY_MAX_BYTES: usize = 64 * 1024;
const REFRESH_NONCE_HEADER: HeaderName = HeaderName::from_static("x-skv-refresh-nonce");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginBody {
    user_name: String,
    password: String,
    timestamp: u64,
    login_nonce: String,
}

fn unavailable() -> AccountError {
    account_err!(
        AccountErrorCode::IoError,
        "administrator authentication unavailable"
    )
}

fn invalid_param(message: &'static str) -> AccountError {
    account_err!(AccountErrorCode::InvalidParam, "{}", message)
}

fn account_reply<T: Serialize>(result: AccountResult<T>) -> HyperResponse {
    <HyperResponse as sfo_http::http_server::Response>::from_result(result)
}

fn ip_only(addr: &str) -> String {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if let Ok(socket) = trimmed.parse::<SocketAddr>() {
        return socket.ip().to_string();
    }
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return ip.to_string();
    }
    trimmed.to_string()
}

fn login_rate_key(request: &HyperRequest) -> String {
    const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
    if let Some(value) = request.header_all(X_REAL_IP).into_iter().next() {
        if let Ok(text) = value.to_str() {
            let key = ip_only(text);
            if !key.is_empty() {
                return key;
            }
        }
    }
    if let Some(peer) = request
        .peer_addr()
        .map(|value| ip_only(&value))
        .filter(|value| !value.is_empty())
    {
        return peer;
    }
    if let Some(remote) = request
        .remote()
        .map(|value| ip_only(&value))
        .filter(|value| !value.is_empty())
    {
        return remote;
    }
    "unknown".to_string()
}

async fn read_bounded_body(request: &mut HyperRequest, limit: usize) -> AccountResult<Vec<u8>> {
    if let Some(value) = request.header_all(header::CONTENT_LENGTH).into_iter().next() {
        if let Ok(text) = value.to_str() {
            if let Ok(length) = text.trim().parse::<u64>() {
                if length > limit as u64 {
                    return Err(invalid_param("login request body exceeds size limit"));
                }
            }
        }
    }
    let mut body = request
        .take_http_body()
        .map_err(|_| invalid_param("login request body is unreadable"))?;
    let mut buffer = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| invalid_param("login request body is unreadable"))?;
        if !frame.is_data() {
            return Err(invalid_param("login request body contains unsupported trailers"));
        }
        let chunk = frame.into_data().unwrap_or_default();
        if buffer.len().saturating_add(chunk.len()) > limit {
            return Err(invalid_param("login request body exceeds size limit"));
        }
        buffer.extend_from_slice(&chunk);
    }
    Ok(buffer)
}

async fn login_exchange(
    request: &mut HyperRequest,
    manager: &AdminAccountManager,
) -> AccountResult<ContractLogin> {
    let key = login_rate_key(request);
    if !manager.limits.allow(&key) {
        return Err(account_err!(
            AccountErrorCode::TooManyRequests,
            "Too many login attempts; please try again later"
        ));
    }
    let body = read_bounded_body(request, LOGIN_BODY_MAX_BYTES).await?;
    let parsed: LoginBody =
        serde_json::from_slice(&body).map_err(|_| invalid_param("invalid login request"))?;
    let nonce = b64url_decode_exact::<32>(&parsed.login_nonce)
        .ok_or_else(|| invalid_param("invalid login nonce"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| unavailable())?
        .as_secs();
    manager
        .login_contract(
            &parsed.user_name,
            &parsed.password,
            parsed.timestamp,
            &nonce,
            now,
        )
        .await
}

async fn login_endpoint(
    mut request: HyperRequest,
    manager: AdminAccountManager,
    listener: Option<Arc<dyn LoginEventListener>>,
) -> HyperResponse {
    let source_ip = request
        .peer_addr()
        .and_then(|addr| addr.parse::<SocketAddr>().ok())
        .map(|addr| addr.ip().to_canonical());
    let result = login_exchange(&mut request, &manager).await;
    if let (Ok(login), Some(listener)) = (&result, &listener) {
        if !listener.prepare_login(&login.actor, source_ip).await {
            let mut response=HyperResponse::new(http::StatusCode::SERVICE_UNAVAILABLE);
            use sfo_http::http_server::Response;
            response.insert_header(header::CACHE_CONTROL, http::HeaderValue::from_static("no-store"));
            let _=response.set_content_type("application/json");
            response.set_body(br#"{"error":"storage"}"#.to_vec());
            return response;
        }
    }
    let outcome = if result.is_ok() {
        LoginOutcome::Succeeded {
            subject: AdminIdentity::SUBJECT,
        }
    } else {
        LoginOutcome::Failed
    };
    if let Some(listener) = &listener {
        listener
            .on_login(LoginEvent { outcome, source_ip })
            .await;
    }
    account_reply(result)
}

fn bearer_refresh_token(request: &HyperRequest) -> Option<String> {
    let headers = request.header_all(header::AUTHORIZATION);
    let [header] = headers.as_slice() else {
        return None;
    };
    let (scheme, token) = header.to_str().ok()?.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
        return None;
    }
    Some(token.to_owned())
}

async fn refresh_exchange(
    request: &HyperRequest,
    manager: &AdminAccountManager,
) -> AccountResult<ContractRefresh> {
    let token =
        bearer_refresh_token(request).ok_or_else(|| invalid_param("missing refresh credential"))?;
    let nonces = request.header_all(REFRESH_NONCE_HEADER.clone());
    let [value] = nonces.as_slice() else {
        return Err(invalid_param("invalid refresh nonce"));
    };
    let text = value
        .to_str()
        .map_err(|_| invalid_param("invalid refresh nonce"))?;
    let nonce = b64url_decode_exact::<32>(text).ok_or_else(|| invalid_param("invalid refresh nonce"))?;
    manager.refresh_contract(&token, &nonce).await
}

pub(super) struct ContractRoutes<'a> {
    pub(super) server: &'a mut HyperHttpServer,
    pub(super) manager: AdminAccountManager,
    pub(super) listener: Option<Arc<dyn LoginEventListener>>,
}

impl HttpServer<HyperRequest, HyperResponse> for ContractRoutes<'_> {
    fn serve(
        &mut self,
        path: &str,
        method: HttpMethod,
        ep: impl Endpoint<HyperRequest, HyperResponse>,
    ) {
        if method == HttpMethod::POST && path == LOGIN_ROUTE {
            let manager = self.manager.clone();
            let listener = self.listener.clone();
            self.server.serve(path, method, move |request: HyperRequest| {
                let manager = manager.clone();
                let listener = listener.clone();
                async move { Ok(login_endpoint(request, manager, listener).await) }
            });
            return;
        }
        if method == HttpMethod::POST && path == REFRESH_ROUTE {
            let manager = self.manager.clone();
            self.server.serve(path, method, move |request: HyperRequest| {
                let manager = manager.clone();
                async move {
                    let result = refresh_exchange(&request, &manager).await;
                    Ok(account_reply(result))
                }
            });
            return;
        }
        self.server.serve(path, method, ep);
    }

    fn serve_dir(&mut self, path: &str, dir: impl AsRef<Path>) -> HttpResult<()> {
        self.server.serve_dir(path, dir)
    }

    fn serve_file(&mut self, path: &str, file: impl AsRef<Path>) -> HttpResult<()> {
        self.server.serve_file(path, file)
    }
}
