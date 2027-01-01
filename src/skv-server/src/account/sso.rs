//! Short-lived management sessions. Only the exchange endpoint accepts a Zone JWT.
use std::{net::{IpAddr, SocketAddr}, sync::Arc, time::{SystemTime, UNIX_EPOCH}};

use ed25519_dalek::pkcs8::EncodePrivateKey;
use http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sfo_http::{
    errors::HttpResult, http_server::{HttpServer, Request, Response},
    hyper_server::{HyperRequest, HyperResponse},
};

use super::{
    AdminAuthError as Error, AdminAuthenticator, AdminIdentity, AdminLoginRateLimitConfig,
    AppRuntime, FramePart, HyperHttpServer, ProofKey, b64url_decode_exact, b64url_encode,
    framed, rate_limit::LoginRateLimiter, sha256, signing_key,
};

const TTL: u64 = 300;
const ISSUER: &str = "skv-buckyos-v1";
const NONCE: header::HeaderName = header::HeaderName::from_static("x-skv-login-nonce");

#[async_trait::async_trait]
pub trait AppLoginListener: Send + Sync + 'static {
    async fn denied(&self, _user: &str) {}
    async fn prepare_user(&self, _user: &str, _did: &str) -> Result<(), Error> { Ok(()) }
    async fn on_app_login(&self, operator: Option<&str>, source: Option<IpAddr>);
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    sub: String,
    iat: u64,
    exp: u64,
    jti: String,
    generation: u64,
}

fn now() -> Result<u64, Error> {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs()).map_err(|_| Error::Unavailable)
}

fn bearer(value: &HeaderValue) -> Result<&str, Error> {
    let (scheme, token) = value.to_str().ok().and_then(|v| v.split_once(' '))
        .ok_or(Error::InvalidToken)?;
    if !scheme.eq_ignore_ascii_case("bearer") || token.is_empty() || token.len() > 16384
        || !token.bytes().all(|b| b.is_ascii_graphic() && b != b',')
    {
        return Err(Error::InvalidToken);
    }
    Ok(token)
}

pub(super) struct Sessions {
    signing: EncodingKey,
    verification: DecodingKey,
    audience: String,
    invalidated: std::sync::Mutex<std::collections::HashMap<String, u64>>,
}

impl Sessions {
    fn new(app: &AppRuntime, proof: &ProofKey) -> Result<Self, Error> {
        let path = app.data_dir.join("admin-signing.der");
        let key = signing_key::load_or_create(&path, getrandom::getrandom)?;
        let der = key.to_pkcs8_der().map_err(|_| Error::InvalidSigningKey)?;
        let binding = framed(&[
            FramePart::Str(&app.zone_host), FramePart::Str(&app.instance_id),
            FramePart::Bytes(&proof.public_bytes()),
        ]);
        Ok(Self {
            signing: EncodingKey::from_ed_der(der.as_bytes()),
            verification: DecodingKey::from_ed_der(key.verifying_key().as_bytes()),
            audience: b64url_encode(&sha256(&binding)),
            invalidated: Default::default(),
        })
    }

    pub(super) fn invalidate(&self, user: &str) {
        *self.invalidated.lock().unwrap_or_else(|e| e.into_inner()).entry(user.into()).or_default() += 1;
    }

    fn generation(&self, user: &str) -> u64 {
        *self.invalidated.lock().unwrap_or_else(|e| e.into_inner()).get(user).unwrap_or(&0)
    }

    fn issue(&self, subject: &str, upstream_exp: u64) -> Result<(String, u64), Error> {
        let iat = now()?;
        let exp = upstream_exp.min(iat + TTL);
        if exp <= iat { return Err(Error::InvalidToken); }
        let mut entropy = [0; 32];
        getrandom::getrandom(&mut entropy).map_err(|_| Error::Unavailable)?;
        let claims = Claims {
            iss: ISSUER.into(), aud: self.audience.clone(), sub: subject.into(), generation: self.generation(subject),
            iat, exp, jti: b64url_encode(&entropy),
        };
        let token = jsonwebtoken::encode(&Header::new(Algorithm::EdDSA), &claims, &self.signing)
            .map_err(|_| Error::Unavailable)?;
        Ok((token, exp))
    }

    pub(super) fn authenticate(&self, headers: &HeaderMap) -> Result<AdminIdentity, Error> {
        let mut values = headers.get_all(header::AUTHORIZATION).iter();
        let token = bearer(values.next().ok_or(Error::InvalidToken)?)?;
        if values.next().is_some() || token.len() > 4096 { return Err(Error::InvalidToken); }
        let mut policy = Validation::new(Algorithm::EdDSA);
        policy.leeway = 0;
        policy.set_audience(&[self.audience.as_str()]);
        policy.set_issuer(&[ISSUER]);
        let claims = jsonwebtoken::decode::<Claims>(token, &self.verification, &policy)
            .map_err(|_| Error::InvalidToken)?.claims;
        let t = now()?;
        if claims.iat > t || claims.exp <= t || claims.exp - claims.iat > TTL
            || claims.generation != self.generation(&claims.sub) || claims.aud != self.audience
        {
            return Err(Error::InvalidToken);
        }
        Ok(AdminIdentity::app(claims.sub.into()))
    }
}

enum ExchangeFailure { Auth(Error), Storage }

impl From<Error> for ExchangeFailure {
    fn from(value: Error) -> Self { Self::Auth(value) }
}

struct Exchange {
    app: Arc<AppRuntime>,
    sessions: Arc<Sessions>,
    proof: ProofKey,
    limits: LoginRateLimiter,
    listener: Arc<dyn AppLoginListener>,
}

impl Exchange {
    async fn login(&self, request: HyperRequest) -> HttpResult<HyperResponse> {
        let source = request.peer_addr().and_then(|a| a.parse::<SocketAddr>().ok())
            .map(|a| a.ip().to_canonical());
        let result = self.exchange(request, source).await;
        let actor = result.as_ref().ok().and_then(|v| v["subject"].as_str());
        self.listener.on_app_login(actor, source).await;
        match result {
            Ok(value) => reply(StatusCode::OK, &value),
            Err(ExchangeFailure::Storage) => reply(StatusCode::SERVICE_UNAVAILABLE, &json!({"error":"storage"})),
            Err(ExchangeFailure::Auth(error)) => {
                let status = match error {
                    Error::InvalidToken => StatusCode::UNAUTHORIZED,
                    Error::InvalidCredentials => StatusCode::FORBIDDEN,
                    Error::RateLimited => StatusCode::TOO_MANY_REQUESTS,
                    Error::InvalidConfig => StatusCode::BAD_REQUEST,
                    _ => StatusCode::SERVICE_UNAVAILABLE,
                };
                reply(status, &json!({"error":status.canonical_reason()}))
            }
        }
    }

    async fn exchange(&self, request: HyperRequest, source: Option<IpAddr>) -> Result<Value, ExchangeFailure> {
        self.limits.admit(source.ok_or(Error::Unavailable)?)?;
        let authorization = request.header_all(header::AUTHORIZATION);
        let [value] = authorization.as_slice() else { return Err(Error::InvalidToken.into()); };
        let token = bearer(value)?;
        let nonces = request.header_all(NONCE);
        let [value] = nonces.as_slice() else { return Err(Error::InvalidConfig.into()); };
        let nonce = value.to_str().ok().and_then(b64url_decode_exact::<32>)
            .ok_or(Error::InvalidConfig)?;
        drop(request);
        let (subject, did, upstream_exp) = self.app.verified_user(token).await?;
        if !self.app.available(&subject).await? {
            self.listener.denied(&subject).await;
            return Err(Error::InvalidCredentials.into());
        }
        self.listener.prepare_user(&subject, &did).await.map_err(|err| match err {
            Error::InvalidCredentials => ExchangeFailure::Auth(err),
            _ => ExchangeFailure::Storage,
        })?;
        let (session, expires_at) = self.sessions.issue(&subject, upstream_exp)?;
        let key = self.proof.public_bytes();
        let message = framed(&[
            FramePart::Str(ISSUER), FramePart::Str(&self.app.zone_host),
            FramePart::Bytes(&sha256(self.app.instance_id.as_bytes())),
            FramePart::Str(&subject), FramePart::Bytes(&nonce),
            FramePart::Bytes(&sha256(session.as_bytes())), FramePart::U64(expires_at),
            FramePart::Bytes(&key),
        ]);
        let signature = self.proof.sign(&message).ok_or(Error::Unavailable)?;
        Ok(json!({
            "session": session, "subject": subject, "expires_at": expires_at,
            "proof_public_key": b64url_encode(&key), "signature": b64url_encode(&signature),
        }))
    }
}

fn reply(status: StatusCode, value: &Value) -> HttpResult<HyperResponse> {
    let mut response = HyperResponse::new(status);
    response.insert_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.set_content_type("application/json")?;
    response.set_body(value.to_string().into_bytes());
    Ok(response)
}

/// Installs the App-only login route. Password and local refresh endpoints stay unregistered.
pub fn register_app(
    server: &mut HyperHttpServer,
    app: Arc<AppRuntime>,
    limits: AdminLoginRateLimitConfig,
    listener: Arc<dyn AppLoginListener>,
) -> Result<AdminAuthenticator, Error> {
    let proof = ProofKey::generate()?;
    let sessions = Arc::new(Sessions::new(&app, &proof)?);
    let exchange = Arc::new(Exchange {
        app, sessions: sessions.clone(), proof: proof.clone(),
        limits: LoginRateLimiter::new(limits), listener,
    });
    server.serve("/account/buckyos_login", Method::POST, move |request| {
        let exchange = exchange.clone();
        async move { exchange.login(request).await }
    });
    Ok(AdminAuthenticator::app(sessions, proof))
}
