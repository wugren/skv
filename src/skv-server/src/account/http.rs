use std::sync::Arc;

use http::{HeaderMap, HeaderName, HeaderValue, Method, header};
use serde::de::DeserializeOwned;
use sfo_account::{AccountErrorCode, RequestAuthenticator};
use sfo_http::{
    errors::{ErrorCode, HttpError, HttpResult},
    http_server::{HttpBody, Request},
};

use super::{AdminAuthError, AdminIdentity, manager::SessionPolicy, proof::ProofKey};

pub struct AdminAuthenticator {
    authenticator: Backend,
    proof: ProofKey,
}

enum Backend {
    Local(RequestAuthenticator<AdminIdentity>),
    App(Arc<super::sso::Sessions>),
}

impl AdminAuthenticator {
    pub(super) fn new(sessions: Arc<SessionPolicy>, proof: ProofKey) -> Self {
        Self {
            authenticator: Backend::Local(RequestAuthenticator::new(sessions, None)),
            proof,
        }
    }

    pub(super) fn app(sessions: Arc<super::sso::Sessions>, proof: ProofKey) -> Self {
        Self { authenticator: Backend::App(sessions), proof }
    }

    pub fn invalidate_app_user(&self, user: &str) {
        if let Backend::App(sessions) = &self.authenticator { sessions.invalidate(user); }
    }

    /// Public P-256 proof key for this process, encoded as 65-byte uncompressed point.
    pub fn proof_public_key(&self) -> [u8; 65] {
        self.proof.public_bytes()
    }

    /// Signs protocol proofs with the process key. Only call from trusted, domain-specific adapters.
    pub fn sign_proof(&self, message: &[u8]) -> Option<[u8; 64]> {
        self.proof.sign(message)
    }

    /// Authenticates a protected request from its headers.
    pub async fn authenticate(&self, headers: &HeaderMap) -> Result<AdminIdentity, AdminAuthError> {
        let local = match &self.authenticator {
            Backend::Local(local) => local,
            Backend::App(app) => return app.authenticate(headers),
        };
        local
            .authenticate(&AuthHeaders::new(headers))
            .await
            .map_err(|error| match error.code() {
                AccountErrorCode::Failed | AccountErrorCode::IoError => AdminAuthError::Unavailable,
                _ => AdminAuthError::InvalidToken,
            })
    }
}

struct AuthHeaders(HeaderMap);

impl AuthHeaders {
    fn new(headers: &HeaderMap) -> Self {
        let mut auth = HeaderMap::new();
        for value in headers.get_all(header::AUTHORIZATION) {
            auth.append(header::AUTHORIZATION, value.clone());
        }
        if auth.len() == 1 {
            // Preserve the header API's allowance for multiple spaces after the scheme.
            let normalized = auth
                .get(header::AUTHORIZATION)
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.split_once(' '))
                .filter(|(_, value)| value.starts_with(' '))
                .and_then(|(scheme, value)| {
                    HeaderValue::from_str(&format!("{scheme} {}", value.trim_start_matches(' ')))
                        .ok()
                });
            if let Some(mut normalized) = normalized {
                normalized.set_sensitive(true);
                auth.insert(header::AUTHORIZATION, normalized);
            }
        }
        Self(auth)
    }
}

fn missing_request_data() -> HttpError {
    HttpError::new(
        ErrorCode::InvalidParam,
        "authentication headers only".into(),
    )
}

#[async_trait::async_trait]
impl Request for AuthHeaders {
    fn peer_addr(&self) -> Option<String> {
        None
    }
    fn local_addr(&self) -> Option<String> {
        None
    }
    fn remote(&self) -> Option<String> {
        None
    }
    fn host(&self) -> Option<String> {
        None
    }
    fn path(&self) -> &str {
        "/"
    }
    fn method(&self) -> Method {
        Method::GET
    }
    fn content_type(&self) -> Option<String> {
        None
    }
    fn header(&self, key: impl Into<HeaderName>) -> Option<HeaderValue> {
        self.0.get(key.into()).cloned()
    }
    fn header_all(&self, key: impl Into<HeaderName>) -> Vec<HeaderValue> {
        self.0.get_all(key.into()).iter().cloned().collect()
    }
    fn param(&self, _key: &str) -> HttpResult<&str> {
        Err(missing_request_data())
    }
    fn query<T: DeserializeOwned>(&self) -> HttpResult<T> {
        Err(missing_request_data())
    }
    fn take_http_body(&mut self) -> HttpResult<HttpBody> {
        Err(missing_request_data())
    }
    async fn body_bytes(&mut self) -> HttpResult<Vec<u8>> {
        Err(missing_request_data())
    }
    async fn body_string(&mut self) -> HttpResult<String> {
        Err(missing_request_data())
    }
    async fn body_json<T: DeserializeOwned>(&mut self) -> HttpResult<T> {
        Err(missing_request_data())
    }
    async fn body_form<T: DeserializeOwned>(&mut self) -> HttpResult<T> {
        Err(missing_request_data())
    }
}
