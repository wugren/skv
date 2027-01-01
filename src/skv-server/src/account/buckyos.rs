//! BuckyOS AppService adapter. The node supplies the Zone document and an
//! isolated host gateway. Neither URLs nor trust settings come from the browser.

use std::{
    ffi::OsString,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use reqwest::{Client, StatusCode};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{AdminAuthError, b64url_decode_canonical};
use AdminAuthError::{InvalidConfig, InvalidCredentials, InvalidToken, Unavailable};

const MAX_TOKEN: usize = 16 * 1024;
const MAX_RESPONSE: usize = 64 * 1024;
const HUB: &str = "verify-hub";
const PANEL: &str = "control-panel";

struct ServiceSession {
    access: Zeroizing<String>,
    refresh: Zeroizing<String>,
    expires: u64,
}

pub struct AppRuntime {
    service: tokio::sync::Mutex<Option<ServiceSession>>,
    pub app_id: String,
    pub instance_id: String,
    pub owner: String,
    pub zone_host: String,
    pub data_dir: PathBuf,
    zone_id: String,
    gateway: String,
    assertion: Mutex<Option<Zeroizing<String>>>,
    client: Client,
    seq: AtomicU64,
}

impl AppRuntime {
    pub fn from_env() -> Result<Option<Self>, AdminAuthError> {
        Self::from_vars(|name| std::env::var_os(name))
    }

    pub(super) fn from_vars(
        mut read: impl FnMut(&str) -> Option<OsString>,
    ) -> Result<Option<Self>, AdminAuthError> {
        let vars = [
            "BUCKYOS_APP_DID",
            "BUCKYOS_APP_ID",
            "BUCKYOS_APP_INSTANCE_ID",
            "BUCKYOS_OWNER_USER_ID",
            "BUCKYOS_DATA_DIR",
            "BUCKYOS_APP_TOKEN",
            "BUCKYOS_ZONE_CONFIG",
            "BUCKYOS_HOST_GATEWAY",
        ]
        .map(&mut read);
        let host = read("BUCKYOS_ZONE_HOST");
        if vars.iter().all(Option::is_none) && host.is_none() && read("app_instance_config").is_none() {
            return Ok(None);
        }
        let [did, app_id, instance_id, owner, data_dir, assertion, config, gateway] = vars.map(|value| {
            value
                .and_then(|s| s.into_string().ok())
                .filter(|s| !s.is_empty() && s.trim() == s)
                .ok_or(InvalidConfig)
        });
        let (app_id, instance_id, owner) = (app_id?, instance_id?, owner?);
        let data_dir = PathBuf::from(data_dir?);
        let gateway = gateway?;
        let assertion = Zeroizing::new(assertion?);
        if !valid_app_id(&app_id, &did?)
            || owner.len() > 64
            || !owner.bytes().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'-' | b'_' | b'.')
            })
            || instance_id != format!("{app_id}@{owner}")
            || !data_dir.is_absolute()
            || assertion.len() > MAX_TOKEN
            || !internal_gateway(&gateway)
        {
            return Err(InvalidConfig);
        }

        let (zone_id, zone_host) = zone_identity(&config?)?;
        if let Some(host) = host {
            let host = host.to_str().ok_or(InvalidConfig)?;
            if !host.trim_end_matches('.').eq_ignore_ascii_case(&zone_host) {
                return Err(InvalidConfig);
            }
        }

        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .timeout(Duration::from_secs(4))
            .build()
            .map_err(|_| Unavailable)?;
        Ok(Some(Self {
            app_id,
            instance_id,
            owner,
            zone_host,
            data_dir,
            zone_id,
            gateway,
            assertion: Mutex::new(Some(assertion)),
            service: Default::default(),
            client,
            seq: AtomicU64::new(1),
        }))
    }

    fn target(&self) -> Value {
        json!({"kind": "app", "app_instance_id": self.instance_id})
    }

    /// Keep service credentials in memory exclusively for instance availability checks.
    pub async fn bootstrap(&self) -> Result<(), AdminAuthError> {
        let assertion = self.assertion.lock().map_err(|_| Unavailable)?
            .take().ok_or(InvalidConfig)?;
        let params = json!({"type": "jwt", "jwt": assertion.as_str(), "target": self.target()});
        drop(assertion);
        let pair = self.rpc(HUB, "login_by_jwt", params, None).await?;
        *self.service.lock().await = Some(self.service_pair(pair).await?);
        Ok(())
    }

    async fn service_pair(&self, mut pair: Value) -> Result<ServiceSession, AdminAuthError> {
        let Value::String(access) = pair["session_token"].take() else { return Err(Unavailable) };
        let Value::String(refresh) = pair["refresh_token"].take() else { return Err(Unavailable) };
        let access = Zeroizing::new(access);
        let refresh = Zeroizing::new(refresh);
        let expires = self.verify_session(&access, "app").await?;
        Ok(ServiceSession { access, refresh, expires })
    }

    pub fn zone_id(&self) -> &str { &self.zone_id }

    pub async fn available(&self, user: &str) -> Result<bool, AdminAuthError> {
        let token = {
            let mut guard = self.service.lock().await;
            let session = guard.as_mut().ok_or(Unavailable)?;
            if session.expires <= now()? + 10 {
                let pair = self.rpc(HUB, "refresh_token",
                    json!({"refresh_token":session.refresh.as_str()}), None).await?;
                *session = self.service_pair(pair).await?;
            }
            session.access.clone()
        };
        let decision = self.rpc(PANEL, "apps.availability.check", json!({
            "app_instance_id": self.instance_id, "user_id": user
        }), Some(&token)).await.map_err(|_| Unavailable)?;
        if decision["app_id"] != self.app_id || decision["app_instance_id"] != self.instance_id || decision["owner_user_id"] != self.owner {
            return Err(Unavailable);
        }
        decision["allowed"].as_bool().ok_or(Unavailable)
    }

    pub async fn verify_user(&self, token: &str) -> Result<u64, AdminAuthError> {
        let (name, _, exp) = self.verified_user(token).await?;
        if !self.available(&name).await? { return Err(InvalidCredentials); }
        Ok(exp)
    }

    pub(super) async fn verified_user(&self, token: &str) -> Result<(String, String, u64), AdminAuthError> {
        let exp = self.verify_session(token, "user").await?;
        let claims = jwt_payload(token).ok_or(InvalidToken)?;
        let subject = claims["sub"].as_str().ok_or(InvalidToken)?;
        let identity = self.rpc(PANEL, "auth.current_identity", json!({}), Some(token)).await?;
        self.validate_identity_for(&identity, subject)?;
        if exp <= now()? { return Err(InvalidToken); }
        let did = identity["did"].as_str().filter(|id| id.starts_with("did:") && id.len() <= 1024)
            .ok_or(Unavailable)?;
        Ok((subject.to_owned(), did.to_owned(), exp))
    }

    async fn verify_session(&self, token: &str, principal: &str) -> Result<u64, AdminAuthError> {
        if token.len() > MAX_TOKEN {
            return Err(InvalidToken);
        }
        let claims = jwt_payload(token).ok_or(InvalidToken)?;
        let params = json!({"session_token": token, "expected_target": self.target()});
        match self.rpc(HUB, "verify_token", params, None).await?.as_bool() {
            Some(true) => self.validate_claims(&claims, principal, now()?),
            Some(false) => Err(InvalidToken),
            None => Err(Unavailable),
        }
    }

    // Local policy is evaluated only after the hub verifies this exact JWT.
    pub(super) fn validate_claims(
        &self,
        claims: &Value,
        principal: &str,
        now: u64,
    ) -> Result<u64, AdminAuthError> {
        let exp = claims["exp"].as_u64().ok_or(InvalidToken)?;
        if claims["iss"] != HUB
            || claims["zone"] != self.zone_id
            || claims["token_use"] != "session"
            || claims["target_kind"] != "app"
            || claims["appid"] != self.app_id
            || claims["app_instance_id"] != self.instance_id
            || claims["app_owner_user_id"] != self.owner
            || exp <= now
            || ["nbf", "iat"].iter().any(|key| {
                claims.get(*key).is_some_and(|v| v.as_u64().is_none_or(|t| t > now))
            })
        {
            return Err(InvalidToken);
        }
        if claims["principal_kind"] != principal
            || (principal == "app" && claims["sub"] != self.owner)
            || !claims["sub"].as_str().is_some_and(|s| !s.is_empty() && s.len() <= 64
                && s.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || b"-_.".contains(&c)))
            || ["external", "restricted", "sudo"].iter().any(|key| {
                claims.get(*key).is_some_and(|v| v.as_bool() != Some(false))
            })
            || claims.get("scopes").is_some()
            || claims.get("resource_share").is_some()
            || claims.get("support_ticket").is_some()
            || matches!(claims["auth_method"].as_str(), Some("app_access_token" | "cross_zone_assertion"))
        {
            return Err(InvalidCredentials);
        }
        Ok(exp)
    }

    pub(super) fn validate_identity_for(&self, identity: &Value, subject: &str) -> Result<(), AdminAuthError> {
        if identity["kind"].as_str().ok_or(Unavailable)? != "account" {
            return Err(InvalidCredentials);
        }
        let user_id = identity["user_id"].as_str().ok_or(Unavailable)?;
        let user_type = identity["user_type"].as_str().ok_or(Unavailable)?;
        let host = identity["zone_host"].as_str().ok_or(Unavailable)?;
        let restricted = identity["restricted"].as_bool().ok_or(Unavailable)?;
        if user_id != subject
            || !matches!(user_type, "admin" | "user")
            || !host.trim_end_matches('.').eq_ignore_ascii_case(&self.zone_host)
            || restricted
            || identity.get("scopes").is_some_and(|v| !v.as_array().is_some_and(Vec::is_empty))
        {
            return Err(InvalidCredentials);
        }
        Ok(())
    }

    async fn rpc(
        &self,
        service: &str,
        method: &str,
        params: Value,
        token: Option<&str>,
    ) -> Result<Value, AdminAuthError> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let url = format!("http://{}:3180/kapi/{service}", self.gateway);
        let sys = match token {
            Some(token) => json!([seq, token]),
            None => json!([seq]),
        };
        let mut response = self.client
            .post(url)
            .json(&json!({"method": method, "params": params, "sys": sys}))
            .send()
            .await
            .map_err(|_| Unavailable)?;
        match response.status() {
            StatusCode::OK => {}
            StatusCode::UNAUTHORIZED => return Err(InvalidToken),
            StatusCode::FORBIDDEN => return Err(InvalidCredentials),
            _ => return Err(Unavailable),
        }
        let mut bytes = Zeroizing::new(Vec::new());
        while let Some(chunk) = response.chunk().await.map_err(|_| Unavailable)? {
            if chunk.len() > MAX_RESPONSE - bytes.len() {
                return Err(Unavailable);
            }
            bytes.extend_from_slice(&chunk);
        }
        let mut reply: Value = serde_json::from_slice(&bytes).map_err(|_| Unavailable)?;
        if reply["sys"][0].as_u64() != Some(seq) {
            return Err(Unavailable);
        }
        if let Some(error) = reply.get("error") {
            // kRPC sends structured access denials and plain RPCErrors for
            // invalid JWTs. Never propagate upstream messages to logs or HTTP.
            let error = error.as_str().ok_or(Unavailable)?;
            if reply["code"] == "access_denied" {
                return Err(match reply["data"]["reason"].as_str() {
                    Some("authorization_unavailable") => Unavailable,
                    _ => InvalidCredentials,
                });
            }
            // The Control Panel pre-handler also wraps failed account reads
            // and inactive accounts in InvalidToken (sys_auth_backend.rs).
            if service == PANEL {
                if error.starts_with("Invalid token: failed to load user settings:")
                    || error.starts_with("Invalid token: failed to parse user settings:")
                {
                    return Err(Unavailable);
                }
                if error.starts_with("Invalid token: user '") && error.ends_with("' is not active") {
                    return Err(InvalidCredentials);
                }
            }
            if error.starts_with("Invalid token:") || error.starts_with("Token expired:") {
                return Err(InvalidToken);
            }
            return Err(Unavailable);
        }
        reply.get_mut("result").map(Value::take).ok_or(Unavailable)
    }
}

fn now() -> Result<u64, AdminAuthError> {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).map_err(|_| Unavailable)
}

fn internal_gateway(host: &str) -> bool {
    matches!(host, "host.docker.internal" | "host.wslc.internal")
        || host.parse::<Ipv4Addr>().is_ok_and(|ip| ip.is_private() || ip.is_loopback())
}

fn hostname(value: &str) -> bool {
    value.len() <= 253 && value.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
    })
}

// AppId is the DID's raw DNS representation, independent of the Zone bridge.
fn valid_app_id(app_id: &str, did: &str) -> bool {
    if !hostname(app_id) {
        return false;
    }
    match app_id.strip_suffix(".did") {
        Some(raw) => raw.rsplit_once('.').is_some_and(|(id, method)| {
            method != "web" && did == format!("did:{method}:{id}")
        }),
        None => did == format!("did:web:{app_id}"),
    }
}

fn zone_identity(config: &str) -> Result<(String, String), AdminAuthError> {
    let config: Value = serde_json::from_str(config).map_err(|_| InvalidConfig)?;
    let raw = config["zone_document"].as_str().ok_or(InvalidConfig)?;
    // As in ZoneConfig::zone_document, the injected document itself is trusted.
    let doc: Value = serde_json::from_str(raw).ok().or_else(|| jwt_payload(raw)).ok_or(InvalidConfig)?;
    let id = doc["id"].as_str().ok_or(InvalidConfig)?;
    let host = doc["hostname"].as_str().ok_or(InvalidConfig)?
        .trim().trim_end_matches('.').to_ascii_lowercase();
    let (method, name) = id.strip_prefix("did:").and_then(|s| s.split_once(':')).ok_or(InvalidConfig)?;
    if method.is_empty() || name.is_empty() || id.contains(char::is_whitespace) || !hostname(&host) {
        return Err(InvalidConfig);
    }
    Ok((id.to_owned(), host))
}

fn jwt_payload(token: &str) -> Option<Value> {
    let mut parts = token.split('.');
    let header = parts.next()?;
    let payload = parts.next()?;
    let signature = parts.next()?;
    if header.is_empty() || signature.is_empty() || parts.next().is_some() {
        return None;
    }
    serde_json::from_slice(&b64url_decode_canonical(payload, MAX_RESPONSE)?).ok()
}
