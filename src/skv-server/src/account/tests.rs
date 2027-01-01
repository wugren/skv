use std::{
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sfo_account::AccountErrorCode;
use sfo_http::{http_server::HttpServerConfig, hyper_server::HyperHttpServer};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    task::{JoinHandle, JoinSet},
};

use super::{
    AdminAccountConfig, AdminAuthError, AdminAuthenticator, AdminLoginRateLimitConfig,
    manager::AdminAccountManager, register_with_manager,
};

const USER: &str = "synthetic-admin";
const PASSWORD: &str = "synthetic-initial-password";
const LOGIN: &str = "/account/login";
const REFRESH: &str = "/account/refresh_session";
const ACCESS_SUB: &str = "skv-server-admin";
const REFRESH_SUB: &str = "skv-server-admin-refresh";

fn login_digest(password: &str, timestamp: u64) -> String {
    let inner: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(inner);
    hasher.update(timestamp.to_string().as_bytes());
    let outer: [u8; 32] = hasher.finalize().into();
    outer.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn login_body(user: &str, password: &str, timestamp: u64, nonce: &[u8; 32]) -> Value {
    json!({
        "user_name": user,
        "password": login_digest(password, timestamp),
        "timestamp": timestamp,
        "login_nonce": URL_SAFE_NO_PAD.encode(nonce),
    })
}

fn next_timestamp(next: &Mutex<u64>) -> u64 {
    let now = now();
    let mut next = next.lock().unwrap();
    if *next == 0 || *next > now || *next + 29 < now {
        *next = now;
    }
    let timestamp = *next;
    *next = next.saturating_sub(1);
    timestamp
}

struct Fixture {
    key: SigningKey,
}

impl Fixture {
    fn new(seed: u8) -> Self {
        Self { key: SigningKey::from_bytes(&[seed; 32]) }
    }

    fn encoded(&self) -> String {
        STANDARD.encode(self.key.to_pkcs8_der().unwrap().as_bytes())
    }

    fn manager(&self, password: &str, limit: usize) -> AdminAccountManager {
        let config: AdminAccountConfig = serde_json::from_value(
            json!({"username":USER,"password":password,"signing_key":self.encoded()}),
        )
        .unwrap();
        let limit = AdminLoginRateLimitConfig::new(Duration::from_secs(300), limit).unwrap();
        AdminAccountManager::new(config, limit).unwrap()
    }

    fn sign(&self, claims: &Value) -> String {
        let der = self.key.to_pkcs8_der().unwrap();
        encode(
            &Header::new(Algorithm::EdDSA),
            claims,
            &EncodingKey::from_ed_der(der.as_bytes()),
        )
        .unwrap()
    }
}

/// A scoped real listener on loopback. The accept task owns and aborts all connections on drop.
struct Loopback {
    address: SocketAddr,
    client: reqwest::Client,
    acceptor: JoinHandle<()>,
    auth: AdminAuthenticator,
    login_next: Mutex<u64>,
}

impl Loopback {
    async fn start(manager: &AdminAccountManager) -> Self {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", address.port()));
        let auth = register_with_manager(&mut server, manager);
        let server = Arc::new(server);
        let acceptor = tokio::spawn(async move {
            let mut connections = JoinSet::new();
            loop {
                tokio::select! {
                    incoming = listener.accept() => {
                        let (stream, _) = incoming.unwrap();
                        let server = server.clone();
                        connections.spawn(async move { server.serve_connection(stream).await.unwrap() });
                    }
                    Some(closed) = connections.join_next(), if !connections.is_empty() => closed.unwrap(),
                }
            }
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(8))
            .build()
            .unwrap();
        Self {
            address,
            client,
            acceptor,
            auth,
            login_next: Mutex::new(0),
        }
    }

    fn request(&self, method: http::Method, path: &str) -> reqwest::RequestBuilder {
        self.client
            .request(method, format!("http://{}{path}", self.address))
    }

    fn login(&self, name: &str, password: &str) -> reqwest::RequestBuilder {
        let timestamp = next_timestamp(&self.login_next);
        self.request(http::Method::POST, LOGIN)
            .json(&login_body(name, password, timestamp, &[17; 32]))
    }

    fn malformed(&self) -> reqwest::RequestBuilder {
        self.request(http::Method::POST, LOGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body("{")
    }

    async fn refresh(&self, token: &str) -> reqwest::Response {
        self.request(http::Method::POST, REFRESH)
            .bearer_auth(token)
            .header("X-SKV-Refresh-Nonce", URL_SAFE_NO_PAD.encode([5u8; 32]))
            .send()
            .await
            .unwrap()
    }
}

impl Drop for Loopback {
    fn drop(&mut self) {
        self.acceptor.abort();
    }
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn bearer(jwt: &str) -> HeaderMap {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {jwt}")).unwrap(),
    );
    headers
}

async fn json_body(response: reqwest::Response, code: impl Into<u16>) -> Value {
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!response.headers().contains_key(header::CACHE_CONTROL));
    assert!(!response.headers().contains_key(header::WWW_AUTHENTICATE));
    let body: Value = response.json().await.unwrap();
    let code = code.into();
    assert_eq!(body["err"], code);
    if code != 0 {
        assert!(body["result"].is_null());
    }
    body
}

fn token(value: &Value, name: &str) -> String {
    value.get("result").unwrap_or(value)[name]
        .as_str()
        .unwrap()
        .to_owned()
}

fn claims(jwt: &str) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap()
}

fn session_claims(sub: &str, exp: u64) -> Value {
    json!({"sub": sub, "iat":exp.saturating_sub(900), "exp":exp, "data":{"subject":"admin", "nonce":"synthetic"}})
}

mod integration {
    use super::*;

    #[tokio::test]
    async fn t007_signing_failure_notifies_once() {
        use crate::account::{
            LoginEvent, LoginEventListener, LoginOutcome, credentials::FAIL_SESSION_ENCODING,
            register_with_login_listener,
        };

        struct Capture(std::sync::mpsc::Sender<LoginEvent>);
        #[async_trait::async_trait]
        impl LoginEventListener for Capture {
            async fn on_login(&self, event: LoginEvent) {
                self.0.send(event).unwrap();
            }
        }

        let fixture = Fixture::new(84);
        let config = serde_json::from_value(json!({
            "username": USER, "password": PASSWORD, "signing_key": fixture.encoded(),
        }))
        .unwrap();
        let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 4).unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", address.port()));
        let (tx, rx) = std::sync::mpsc::channel();
        register_with_login_listener(&mut server, config, limits, Arc::new(Capture(tx))).unwrap();
        let serve = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            FAIL_SESSION_ENCODING
                .scope((), async {
                    Arc::new(server).serve_connection(stream).await.unwrap();
                })
                .await;
        });
        let response = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap()
            .post(format!("http://{address}{LOGIN}"))
            .header(header::CONNECTION, "close")
            .header("X-Forwarded-For", "192.0.2.9")
            .json(&login_body(USER, PASSWORD, now(), &[13; 32]))
            .send()
            .await
            .unwrap();
        let body = json_body(response, AccountErrorCode::AccountSignerError).await;
        assert_eq!(body["msg"], "could not issue administrator session");
        assert!(body.get("session").is_none() && body.get("refresh_session").is_none());
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            rx.try_iter().collect::<Vec<_>>(),
            [LoginEvent {
                outcome: LoginOutcome::Failed,
                source_ip: Some(ip("127.0.0.1")),
            }]
        );
    }

    #[tokio::test]
    async fn t001_native_hyper_routing_and_wire() {
        let fixture = Fixture::new(33);
        let server = Loopback::start(&fixture.manager(PASSWORD, 10)).await;
        let auth = &server.auth;
        let reply = server.login(USER, PASSWORD).send().await.unwrap();
        assert!(!reply.headers().contains_key(header::SET_COOKIE));
        assert_eq!(reply.headers()[header::ACCESS_CONTROL_MAX_AGE], "3600");
        let login = json_body(reply, 0u16).await;
        assert_eq!(login["result"].as_object().unwrap().len(), 4);
        assert!(login["result"]["proof_public_key"].is_string());
        assert!(login["result"]["server_proof"].is_string());
        let access = token(&login, "session");
        let refresh = token(&login, "refresh_session");
        let nonce = claims(&access)["data"]["nonce"].clone();
        assert!(nonce.is_string());
        assert_ne!(claims(&refresh)["data"]["nonce"], nonce);
        assert_eq!(
            auth.authenticate(&bearer(&access)).await.unwrap().subject(),
            "admin"
        );
        let reply = server.refresh(&refresh).await;
        assert!(!reply.headers().contains_key(header::SET_COOKIE));
        assert_eq!(reply.headers()[header::ACCESS_CONTROL_MAX_AGE], "3600");
        let updated = json_body(reply, 0u16).await;
        assert_eq!(token(&updated, "refresh_session"), refresh);
        assert!(updated["result"]["refresh_signature"].is_string());
        let new_access = token(&updated, "session");
        assert_ne!(new_access, access);
        assert_ne!(claims(&new_access)["data"]["nonce"], nonce);
        assert!(auth.authenticate(&bearer(&new_access)).await.is_ok());
        let rejected = server.refresh(&access).await;
        json_body(rejected, AccountErrorCode::SessionInvalid).await;

        for url in [
            "/admin/auth/login",
            "/account/login_web",
            "/admin/auth/refresh",
            "/unknown",
        ] {
            let response = server
                .request(http::Method::POST, url)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
            assert_eq!(response.headers()[header::ACCESS_CONTROL_MAX_AGE], "3600");
            assert!(
                !response
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
            assert!(response.headers().get(header::CONTENT_TYPE).is_none());
            assert!(response.bytes().await.unwrap().is_empty());
        }
        let cookie_only_refresh = server
            .request(http::Method::POST, REFRESH)
            .header(
                header::COOKIE,
                format!("__Host-sfo_refresh_session={refresh}"),
            )
            .send()
            .await
            .unwrap();
        json_body(cookie_only_refresh, AccountErrorCode::InvalidParam).await;
        for (method, path) in [
            (http::Method::GET, "/account/get_account_info"),
            (http::Method::POST, "/account/get_account_info_of_session"),
        ] {
            let info = server
                .request(method.clone(), path)
                .bearer_auth(&access)
                .send()
                .await
                .unwrap();
            let info = json_body(info, 0u16).await;
            assert_eq!(info["result"]["subject"], "admin");
            assert_eq!(info["result"]["nonce"], nonce);
            assert!(!info.to_string().contains(PASSWORD));
            let invalid = server
                .request(method, path)
                .bearer_auth(&refresh)
                .send()
                .await
                .unwrap();
            json_body(invalid, AccountErrorCode::SessionInvalid).await;
        }
        let session_query = "/account/get_account_info_of_session";
        let by_body = server
            .request(http::Method::POST, session_query)
            .json(&json!({"session": &access}))
            .send()
            .await
            .unwrap();
        assert!(
            !by_body
                .headers()
                .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
        );
        let info = json_body(by_body, 0u16).await;
        assert_eq!(info["result"]["subject"], "admin");
        assert_eq!(info["result"]["nonce"], nonce);
        for (body, code) in [
            (json!({}), AccountErrorCode::InvalidParam),
            (
                json!({"session": &refresh}),
                AccountErrorCode::SessionInvalid,
            ),
            (
                json!({"session": "not-a-jwt"}),
                AccountErrorCode::SessionInvalid,
            ),
        ] {
            let invalid = server
                .request(http::Method::POST, session_query)
                .json(&body)
                .send()
                .await
                .unwrap();
            json_body(invalid, code).await;
        }
        let conflicting = server
            .request(http::Method::POST, session_query)
            .bearer_auth("not-a-jwt")
            .json(&json!({"session": &access}))
            .send()
            .await
            .unwrap();
        json_body(conflicting, AccountErrorCode::SessionInvalid).await;
        for path in [LOGIN, REFRESH] {
            let bad_method = server
                .request(http::Method::GET, path)
                .send()
                .await
                .unwrap();
            assert_eq!(bad_method.status(), StatusCode::METHOD_NOT_ALLOWED);
            assert_eq!(bad_method.headers()[header::ACCESS_CONTROL_MAX_AGE], "3600");
            assert!(
                !bad_method
                    .headers()
                    .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
            );
            assert!(bad_method.headers().get(header::ALLOW).is_none());
            assert!(bad_method.bytes().await.unwrap().is_empty());
        }
        let cookie = HeaderMap::from_iter([(
            header::COOKIE,
            HeaderValue::from_str(&format!("__Host-sfo_session={access}")).unwrap(),
        )]);
        assert_eq!(
            auth.authenticate(&cookie).await.err(),
            Some(AdminAuthError::InvalidToken)
        );
    }

    #[tokio::test]
    async fn t002_library_limits_before_reading_body() {
        let fixture = Fixture::new(35);
        let manager = fixture.manager(PASSWORD, 2);
        let server = Loopback::start(&manager).await;
        for _ in 0..2 {
            let response = server
                .malformed()
                .header("X-Real-IP", "198.51.100.70")
                .send()
                .await
                .unwrap();
            json_body(response, AccountErrorCode::InvalidParam).await;
        }

        // Hyper solicits the body only when the handler starts polling it.
        let mut stream = TcpStream::connect(server.address).await.unwrap();
        stream.write_all(b"POST /account/login HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 198.51.100.70\r\nContent-Type: application/json\r\nContent-Length: 4096\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = String::new();
        tokio::time::timeout(Duration::from_secs(3), stream.read_to_string(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with("HTTP/1.1 200 "));
        let (_, payload) = response.split_once("\r\n\r\n").unwrap();
        let body: Value = serde_json::from_str(payload).unwrap();
        let limited: u16 = AccountErrorCode::TooManyRequests.into();
        assert_eq!(body["err"], limited);
        assert!(body["result"].is_null());

        let independent = server
            .malformed()
            .header("X-Real-IP", "198.51.100.71")
            .send()
            .await
            .unwrap();
        json_body(independent, AccountErrorCode::InvalidParam).await;
        for expected in [
            AccountErrorCode::InvalidParam,
            AccountErrorCode::InvalidParam,
            AccountErrorCode::TooManyRequests,
        ] {
            json_body(server.malformed().send().await.unwrap(), expected).await;
        }
        assert_eq!(manager.password_evaluations(), (0, 0));

        // Keep the deterministic rolling-window boundary checks.
        use super::super::rate_limit::LoginRateLimiter;
        let peer = ip("127.0.0.1");
        let window = Duration::from_secs(300);
        let limiter = LoginRateLimiter::new(AdminLoginRateLimitConfig::new(window, 2).unwrap());
        let first = std::time::Instant::now();
        assert!(limiter.admit_using(peer, || first).is_ok());
        assert!(limiter.admit_using(peer, || first + window / 2).is_ok());
        assert_eq!(
            limiter.admit_using(peer, || first + window - Duration::from_nanos(1)),
            Err(AdminAuthError::RateLimited)
        );
        assert!(limiter.admit_using(peer, || first + window).is_ok());
        assert_eq!(
            limiter.admit_using(peer, || first + window),
            Err(AdminAuthError::RateLimited)
        );
    }

    #[tokio::test]
    async fn t003_native_errors_and_body_limit() {
        let fixture = Fixture::new(37);
        let manager = fixture.manager(PASSWORD, 10);
        let server = Loopback::start(&manager).await;
        let wrong = json_body(
            server.login(USER, "wrong").send().await.unwrap(),
            AccountErrorCode::InvalidPassword,
        )
        .await;
        let unknown = json_body(
            server.login("unknown", PASSWORD).send().await.unwrap(),
            AccountErrorCode::InvalidPassword,
        )
        .await;
        assert_eq!(wrong, unknown);
        assert_eq!(manager.password_evaluations(), (1, 1));

        const LIMIT: usize = 64 * 1024;
        let mut body = serde_json::to_vec(&login_body(
            USER,
            PASSWORD,
            next_timestamp(&server.login_next),
            &[19; 32],
        ))
        .unwrap();
        body.resize(LIMIT, b' ');
        let request = || {
            server
                .request(http::Method::POST, LOGIN)
                .header(header::CONTENT_TYPE, "application/json")
        };
        let at_limit = request().body(body.clone()).send().await.unwrap();
        assert!(json_body(at_limit, 0u16).await["result"]["session"].is_string());
        body.push(b' ');
        let too_large = request().body(body).send().await.unwrap();
        json_body(too_large, AccountErrorCode::InvalidParam).await;
        json_body(
            server.malformed().send().await.unwrap(),
            AccountErrorCode::InvalidParam,
        )
        .await;
        let invalid = server.refresh("not-a-jwt").await;
        json_body(invalid, AccountErrorCode::SessionInvalid).await;
        assert_eq!(manager.password_evaluations(), (3, 1));

        manager.workers.close_for_test();
        let unavailable = json_body(
            server.login(USER, PASSWORD).send().await.unwrap(),
            AccountErrorCode::IoError,
        )
        .await;
        assert_eq!(
            unavailable["msg"],
            "administrator authentication unavailable"
        );
        assert_eq!(manager.password_evaluations(), (4, 1));

        manager.limits.poison_for_test();
        json_body(
            server.login(USER, PASSWORD).send().await.unwrap(),
            AccountErrorCode::TooManyRequests,
        )
        .await;
        assert_eq!(manager.password_evaluations(), (4, 1));
    }
}

mod dv {
    use super::*;
    use sfo_account::AccountManager;

    async fn check_unchanged_library_token_policy() {
        let fixture = Fixture::new(31);
        let other = Fixture::new(32);
        let manager = fixture.manager(PASSWORD, 5);
        let digest = login_digest(PASSWORD, 0);
        let (access, renewal) = manager
            .sessions
            .login(USER, &digest, 0, None)
            .await
            .unwrap();
        for (jwt, sub, ttl) in [(&access, ACCESS_SUB, 900), (&renewal, REFRESH_SUB, 604_800)] {
            let payload = claims(jwt);
            assert_eq!(payload["sub"], sub);
            assert_eq!(payload["data"]["subject"], "admin");
            assert_eq!(payload["data"].as_object().unwrap().len(), 2);
            let nonce = payload["data"]["nonce"].as_str().unwrap();
            assert_eq!(URL_SAFE_NO_PAD.decode(nonce).unwrap().len(), 16);
            assert_eq!(
                payload["exp"].as_u64().unwrap() - payload["iat"].as_u64().unwrap(),
                ttl
            );
            assert!(payload.get("iss").is_none() && payload.get("aud").is_none());
        }
        assert_eq!(
            manager
                .sessions
                .decode_session(&access)
                .await
                .unwrap()
                .subject(),
            "admin"
        );
        assert!(manager.sessions.refresh_session(&renewal).await.is_ok());
        assert!(manager.sessions.decode_session(&renewal).await.is_err());
        assert!(manager.sessions.refresh_session(&access).await.is_err());

        for sub in [ACCESS_SUB, REFRESH_SUB] {
            let valid = session_claims(sub, now() + 300);
            let signed = fixture.sign(&valid);
            let parts: Vec<_> = signed.split('.').collect();
            let mut tampered = parts[2].as_bytes().to_vec();
            tampered[0] = if tampered[0] == b'A' { b'B' } else { b'A' };
            let altered = format!(
                "{}.{}.{}",
                parts[0],
                parts[1],
                String::from_utf8(tampered).unwrap()
            );
            let hmac = encode(
                &Header::new(Algorithm::HS256),
                &valid,
                &EncodingKey::from_secret(&[42; 32]).unwrap(),
            )
            .unwrap();
            let missing_algorithm = format!(
                "{}.{}.{}",
                URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT"}"#),
                parts[1],
                parts[2]
            );
            let mut invalid = vec![
                altered,
                format!("{}.{}.", parts[0], parts[1]),
                hmac,
                missing_algorithm,
                other.sign(&valid),
            ];
            for (field, value) in [
                ("sub", json!("invalid-subject")),
                ("sub", json!(7)),
                ("exp", json!("later")),
                ("exp", json!(now())),
                ("data", json!({"subject":"not-admin"})),
                ("data", json!({"subject":7})),
            ] {
                let mut wrong = valid.clone();
                wrong[field] = value;
                invalid.push(fixture.sign(&wrong));
            }
            for field in ["sub", "exp", "data"] {
                let mut missing = valid.clone();
                missing.as_object_mut().unwrap().remove(field);
                invalid.push(fixture.sign(&missing));
            }
            let validate = |jwt: String| {
                let sessions = manager.sessions.clone();
                async move {
                    if sub == ACCESS_SUB {
                        sessions.decode_session(&jwt).await.map(|_| ())
                    } else {
                        sessions.refresh_session(&jwt).await.map(|_| ())
                    }
                }
            };
            assert!(validate(signed).await.is_ok(), "valid {sub} fixture");
            for (index, jwt) in invalid.into_iter().enumerate() {
                assert!(
                    validate(jwt).await.is_err(),
                    "{sub} accepted negative fixture {index}"
                );
            }
        }
    }

    #[tokio::test]
    async fn existing_sessions_and_renewal_policy() {
        check_unchanged_library_token_policy().await;
        let fixture = Fixture::new(49);
        // Issue via the unchanged 010 manager independently of the Hyper transport.
        let old_mount = fixture.manager(PASSWORD, 5);
        let digest = login_digest(PASSWORD, 0);
        let (access, renewal) = old_mount
            .sessions
            .login(USER, &digest, 0, None)
            .await
            .unwrap();
        for (jwt, sub, ttl) in [(&access, ACCESS_SUB, 900), (&renewal, REFRESH_SUB, 604_800)] {
            let payload = claims(jwt);
            assert_eq!(payload["sub"], sub);
            assert_eq!(payload["data"]["subject"], "admin");
            assert_eq!(
                payload["exp"].as_u64().unwrap() - payload["iat"].as_u64().unwrap(),
                ttl
            );
        }
        let server = Loopback::start(&fixture.manager(PASSWORD, 5)).await;
        let auth = &server.auth;
        assert!(auth.authenticate(&bearer(&access)).await.is_ok());
        assert_eq!(
            auth.authenticate(&bearer(&renewal)).await.err(),
            Some(AdminAuthError::InvalidToken)
        );
        let updated = json_body(server.refresh(&renewal).await, 0u16).await;
        assert_eq!(token(&updated, "refresh_session"), renewal);
        assert_ne!(token(&updated, "session"), access);

        // Synthetic legacy and expired tokens are signed by the same test key.
        let legacy: Value =
            serde_json::from_str(include_str!("test_legacy_006_jwts.json")).unwrap();
        assert_eq!(
            auth.authenticate(&bearer(&token(&legacy, "access_token")))
                .await
                .err(),
            Some(AdminAuthError::InvalidToken)
        );
        json_body(
            server.refresh(&token(&legacy, "refresh_token")).await,
            AccountErrorCode::SessionInvalid,
        )
        .await;
        let same_key_old_format = fixture.sign(&json!({"iss":"skv-server","aud":ACCESS_SUB,"sub":"admin","purpose":"access","jti":"old","exp":now()+600}));
        let expired = fixture.sign(&session_claims(ACCESS_SUB, now()));
        for invalid in [&same_key_old_format, &expired] {
            assert_eq!(
                auth.authenticate(&bearer(invalid)).await.err(),
                Some(AdminAuthError::InvalidToken)
            );
        }
        for (invalid, code) in [
            (access, AccountErrorCode::SessionInvalid),
            (
                fixture.sign(&session_claims(REFRESH_SUB, now())),
                AccountErrorCode::SessionExpired,
            ),
        ] {
            json_body(server.refresh(&invalid).await, code).await;
        }

        for (remaining, should_rotate) in [(86_401, false), (86_400, true), (86_399, true)] {
            let mut observed = None;
            for _ in 0..12 {
                let at = now();
                let refresh = fixture.sign(&session_claims(REFRESH_SUB, at + remaining));
                let result = server.refresh(&refresh).await;
                if now() == at {
                    observed = Some((at, refresh, result));
                    break;
                }
            }
            let (at, prior_refresh, response) =
                observed.expect("tested the boundary within one clock tick");
            let result = json_body(response, 0u16).await;
            assert_eq!(
                token(&result, "refresh_session") != prior_refresh,
                should_rotate
            );
            assert_eq!(claims(&token(&result, "session"))["exp"], at + 900);
            if should_rotate {
                assert_eq!(
                    claims(&token(&result, "refresh_session"))["exp"],
                    at + 604_800
                );
            }
        }
    }
}

#[test]
fn signing_key_inline_format() {
    use super::signing_key::resolve;
    let encoded = Fixture::new(49).encoded();
    let config = |value: Value| serde_json::from_value::<AdminAccountConfig>(json!({
        "username": USER, "password": PASSWORD, "signing_key": value,
    }));
    let valid = config(json!(encoded)).unwrap();
    assert!(resolve(&valid).is_ok());
    assert!(!format!("{valid:?}").contains(&encoded));
    assert!(config(Value::Null).is_err());
    let mut other = STANDARD.decode(&encoded).unwrap();
    // Change the Ed25519 algorithm identifier to X25519.
    let oid = other.windows(3).position(|w| w == [0x2b, 0x65, 0x70]).unwrap();
    other[oid + 2] = 0x6e;
    for invalid in [
        String::new(), "%%%".to_string(), format!("{encoded}\n"),
        format!("-----BEGIN PRIVATE KEY-----{encoded}-----END PRIVATE KEY-----"),
        STANDARD.encode(b"malformed"), STANDARD.encode(other),
        STANDARD.encode([1u8; 4097]),
        // EncryptedPrivateKeyInfo with an algorithm identifier and ciphertext.
        STANDARD.encode([0x30, 0x0a, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 1, 0]),
    ] {
        let input = config(json!(invalid)).unwrap();
        assert!(matches!(resolve(&input), Err(AdminAuthError::InvalidSigningKey)));
    }
}

#[test]
fn signing_key_first_creation() {
    use super::signing_key::load_or_create;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("admin-signing.der");
    let failed = load_or_create(&path, |_| Err(getrandom::Error::UNSUPPORTED));
    assert!(matches!(failed, Err(AdminAuthError::Unavailable)));
    assert!(!path.exists());

    // Pause every creator after observing the missing file, before publication.
    let barrier = std::sync::Barrier::new(8);
    std::thread::scope(|threads| {
        let handles: Vec<_> = (0..8).map(|_| threads.spawn(|| {
            load_or_create(&path, |out| {
                if out.len() == 32 {
                    barrier.wait();
                }
                getrandom::getrandom(out)
            }).unwrap().verifying_key()
        })).collect();
        let keys: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        let saved = load_or_create(&path, |_| panic!("unexpected rotation")).unwrap();
        assert!(keys.iter().all(|key| key == &saved.verifying_key()));
    });
    assert_eq!(dir.path().read_dir().unwrap().count(), 1);
}


mod buckyos_policy {
    use std::{collections::HashMap, ffi::OsString};

    use super::{AdminAuthError::*, URL_SAFE_NO_PAD, Engine, Value, json};
    use crate::account::AppRuntime;

    type Environment = HashMap<&'static str, OsString>;

    fn fixture() -> Environment {
        let document = json!({"id": "did:bns:test", "hostname": "Zone.Example."});
        let config = json!({"zone_document": document.to_string()});
        HashMap::from([
            ("BUCKYOS_APP_DID", "did:web:skv.example".into()),
            ("BUCKYOS_APP_ID", "skv.example".into()),
            ("BUCKYOS_APP_INSTANCE_ID", "skv.example@installer".into()),
            ("BUCKYOS_OWNER_USER_ID", "installer".into()),
            ("BUCKYOS_DATA_DIR", std::env::temp_dir().join("skv-fixture").into_os_string()),
            ("BUCKYOS_APP_TOKEN", "synthetic-assertion".into()),
            ("BUCKYOS_HOST_GATEWAY", "host.docker.internal".into()),
            ("BUCKYOS_ZONE_CONFIG", config.to_string().into()),
        ])
    }

    fn runtime(vars: &Environment) -> AppRuntime {
        AppRuntime::from_vars(|name| vars.get(name).cloned()).unwrap().unwrap()
    }

    #[test]
    fn buckyos_mode_requires_complete_consistent_environment() {
        assert!(AppRuntime::from_vars(|_| None).unwrap().is_none());
        let vars = fixture();
        let app = runtime(&vars);
        assert_eq!(app.zone_host, "zone.example");
        assert_eq!(app.instance_id, "skv.example@installer");
        assert_eq!(app.data_dir.as_os_str(), vars["BUCKYOS_DATA_DIR"].as_os_str());
        for &key in vars.keys() {
            let mut partial = vars.clone();
            partial.remove(key);
            assert!(matches!(AppRuntime::from_vars(|k| partial.get(k).cloned()), Err(InvalidConfig)), "{key}");
        }
        for key in vars.keys().copied().chain(["BUCKYOS_ZONE_HOST", "app_instance_config"]) {
            let isolated = AppRuntime::from_vars(|k| (k == key).then(OsString::new));
            assert!(matches!(isolated, Err(InvalidConfig)), "{key}");
        }
        for (key, value) in [
            ("BUCKYOS_APP_DID", "did:web:other.example"),
            ("BUCKYOS_APP_ID", "SKV.EXAMPLE"),
            ("BUCKYOS_APP_INSTANCE_ID", "skv.example@other"),
            ("BUCKYOS_OWNER_USER_ID", "other"),
            ("BUCKYOS_APP_TOKEN", " "),
            ("BUCKYOS_DATA_DIR", "../relative"),
            ("BUCKYOS_ZONE_CONFIG", "{}"),
            ("BUCKYOS_ZONE_HOST", "other.example"),
            ("BUCKYOS_HOST_GATEWAY", "public.example"),
            ("BUCKYOS_HOST_GATEWAY", "host.docker.internal@other.example"),
        ] {
            let mut conflict = vars.clone();
            conflict.insert(key, value.into());
            assert!(matches!(AppRuntime::from_vars(|k| conflict.get(k).cloned()), Err(InvalidConfig)), "{key}");
        }
    }

    #[test]
    fn buckyos_mode_accepts_raw_bns_app_id_and_injected_zone_jwt() {
        let mut vars = fixture();
        vars.insert("BUCKYOS_APP_ID", "skv.demo.bns.did".into());
        vars.insert("BUCKYOS_APP_DID", "did:bns:skv.demo".into());
        vars.insert("BUCKYOS_APP_INSTANCE_ID", "skv.demo.bns.did@installer".into());
        let doc = json!({"id": "did:bns:test", "hostname": "desktop.example"});
        let payload = URL_SAFE_NO_PAD.encode(doc.to_string());
        let config = json!({"zone_document": format!("e30.{payload}.c2ln")});
        vars.insert("BUCKYOS_ZONE_CONFIG", config.to_string().into());
        assert_eq!(runtime(&vars).zone_host, "desktop.example");
    }

    fn claims() -> Value {
        json!({
            "iss": "verify-hub", "zone": "did:bns:test", "exp": 1100,
            "appid": "skv.example", "app_instance_id": "skv.example@installer",
            "app_owner_user_id": "installer", "target_kind": "app",
            "sub": "installer", "principal_kind": "user", "token_use": "session"
        })
    }

    #[test]
    fn buckyos_claims_bind_zone_target_and_principal() {
        let app = runtime(&fixture());
        let user = claims();
        assert_eq!(app.validate_claims(&user, "user", 1000), Ok(1100));
        assert_eq!(app.validate_claims(&user, "app", 1000), Err(InvalidCredentials));
        let mut other = user.clone();
        other["sub"] = json!("other");
        assert_eq!(app.validate_claims(&other, "user", 1000), Ok(1100));
        let mut service = user.clone();
        service["principal_kind"] = json!("app");
        assert_eq!(app.validate_claims(&service, "app", 1000), Ok(1100));
        for key in user.as_object().unwrap().keys() {
            let mut missing = user.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(app.validate_claims(&missing, "user", 1000).is_err(), "{key}");
        }
        for (key, value) in [
            ("iss", "other"), ("zone", "did:bns:other"), ("token_use", "refresh"),
            ("appid", "other.example"), ("app_instance_id", "skv.example@other"),
            ("app_owner_user_id", "other"), ("target_kind", "system"),
        ] {
            let mut wrong = user.clone();
            wrong[key] = json!(value);
            assert_eq!(app.validate_claims(&wrong, "user", 1000), Err(InvalidToken), "{key}");
        }
        for (key, value) in [
            ("principal_kind", json!("app")),
            ("principal_kind", json!("anonymous")), ("external", json!(true)),
            ("restricted", json!(true)), ("restricted", json!("false")),
            ("sudo", json!(true)), ("scopes", json!(["account_self"])),
            ("resource_share", json!("share")), ("support_ticket", json!("ticket")),
            ("auth_method", json!("app_access_token")), ("auth_method", json!("cross_zone_assertion")),
        ] {
            let mut denied = user.clone();
            denied[key] = value;
            assert_eq!(app.validate_claims(&denied, "user", 1000), Err(InvalidCredentials), "{key}");
        }
    }

    #[test]
    fn buckyos_upstream_expiry_is_exclusive() {
        let app = runtime(&fixture());
        let mut user = claims();
        user["nbf"] = json!(1000);
        user["iat"] = json!(1000);
        for t in [1000, 1099] {
            assert_eq!(app.validate_claims(&user, "user", t), Ok(1100));
        }
        for t in [999, 1100, 1101] {
            assert_eq!(app.validate_claims(&user, "user", t), Err(InvalidToken));
        }
        for field in ["iat", "nbf", "exp"] {
            let mut malformed = user.clone();
            malformed[field] = json!("1001");
            assert_eq!(app.validate_claims(&malformed, "user", 1000), Err(InvalidToken));
        }
    }

    #[test]
    fn buckyos_current_identity_requires_unrestricted_installer_account() {
        let app = runtime(&fixture());
        let mut account = json!({
            "kind": "account", "user_id": "installer", "zone_host": "zone.example",
            "user_type": "user", "restricted": false
        });
        assert_eq!(app.validate_identity_for(&account, "installer"), Ok(()));
        account["user_type"] = json!("admin");
        assert_eq!(app.validate_identity_for(&account, "installer"), Ok(()));
        for field in account.as_object().unwrap().keys() {
            let mut incomplete = account.clone();
            incomplete.as_object_mut().unwrap().remove(field);
            assert_eq!(app.validate_identity_for(&incomplete, "installer"), Err(Unavailable), "{field}");
        }
        for (key, value) in [
            ("kind", json!("external")), ("kind", json!("anonymous")),
            ("zone_host", json!("other.example")), ("user_id", json!("other")),
            ("user_type", json!("limited")), ("user_type", json!("root")),
            ("restricted", json!(true)), ("scopes", json!(["account_self"])),
        ] {
            let mut denied = account.clone();
            denied[key] = value;
            assert_eq!(app.validate_identity_for(&denied, "installer"), Err(InvalidCredentials), "{key}");
        }
    }
}

mod task034_units {
    use super::{Fixture, PASSWORD, USER, login_body, login_digest, now};
    use crate::account::{
        LoginEvent, LoginEventListener,
        manager::{LoginReplayGuard, Reservation, validate_login_timestamp},
        proof::verify_signature,
        register, register_with_login_listener,
    };
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use hkdf::Hkdf;
    use hmac::{Hmac, Mac};
    use sha2::{Digest, Sha256};
    use crate::{HttpServerConfig, HyperHttpServer};
    use std::{
        sync::Arc,
        time::{Duration, Instant},
    };
    use tokio::net::TcpListener;
    use tokio::task::JoinSet;

    fn test_framed(parts: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        for part in parts {
            out.extend_from_slice(&(part.len() as u16).to_be_bytes());
            out.extend_from_slice(part);
        }
        out
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[tokio::test]
    async fn t013_digest_format_fixed_vectors() {
        let vectors: [(&str, u64, &str); 3] = [
            (
                PASSWORD,
                1_700_000_000,
                "70d0aef1dfd41fb519be16c6b67ac4a3db08f980d4bf681f18c2a4ae13edc64a",
            ),
            (
                "中文 密码 with space",
                1_700_000_001,
                "6945b9cc2f8ac1979ac87c423b0ba45bc3145ea8f68aa70322ac84e62f8bd4a8",
            ),
            (
                "päss",
                1_700_000_003,
                "74b0fd6d4558163bd10872f5dd93f974457f78c99696e042ec44b09abb9596cb",
            ),
        ];
        for (index, (password, timestamp, expected)) in vectors.iter().enumerate() {
            assert_eq!(login_digest(password, *timestamp), *expected);
            let fixture = Fixture::new(100 + index as u8);
            let manager = fixture.manager(password, 20);
            let nonce = [index as u8 + 1; 32];
            let accepted = manager
                .login_contract(USER, expected, *timestamp, &nonce, *timestamp)
                .await;
            assert!(accepted.is_ok(), "vector {index} password={password}");

            let inner: [u8; 32] = Sha256::digest(password.as_bytes()).into();
            let inner_hex_concat = {
                let mut hasher = Sha256::new();
                hasher.update(format!("{}{}", hex(&inner), timestamp).as_bytes());
                hex(&hasher.finalize())
            };
            for invalid in [
                expected.to_uppercase(),
                hex(&inner),
                inner_hex_concat,
                format!("{}=", expected),
                "g".repeat(64),
                String::new(),
            ] {
                let check = fixture.manager(password, 20);
                let result = check
                    .login_contract(USER, &invalid, *timestamp, &nonce, *timestamp)
                    .await;
                assert!(result.is_err(), "invalid digest accepted: {invalid}");
            }
            assert_ne!(hex(&inner), *expected);
        }
    }

    #[test]
    fn t014_time_window_boundaries() {
        let cases = [
            (100u64, 100u64, true),
            (70, 100, true),
            (69, 100, false),
            (101, 100, false),
            (0, 0, true),
            (0, 30, true),
            (0, 31, false),
            (u64::MAX, u64::MAX, true),
            (u64::MAX - 30, u64::MAX, true),
            (u64::MAX - 31, u64::MAX, false),
            (u64::MAX, u64::MAX - 1, false),
            (1_700_000_000_000, 1_700_000_000, false),
        ];
        for (timestamp, now, valid) in cases {
            assert_eq!(
                validate_login_timestamp(timestamp, now).is_ok(),
                valid,
                "timestamp={timestamp} now={now}"
            );
        }
    }

    #[tokio::test]
    async fn multi_user_replay() {
        use super::{claims, AdminAccountConfig, AdminLoginRateLimitConfig, AdminAccountManager};
        use serde_json::json;
        let fixture = Fixture::new(141);
        let accounts = serde_json::from_value(json!([
            {"username":"alice","password":PASSWORD,"signing_key":fixture.encoded()},
            {"username":"bob","password":PASSWORD}
        ])).unwrap();
        let config = AdminAccountConfig::named_accounts(accounts, std::path::Path::new("unused")).unwrap();
        let limit = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 10).unwrap();
        let manager = AdminAccountManager::new(config, limit).unwrap();
        let t = now();
        let digest = login_digest(PASSWORD, t);
        for name in ["alice", "bob"] {
            let login = manager.login_contract(name, &digest, t, &[1;32], t).await.unwrap();
            assert_eq!(claims(&login.session)["data"]["subject"], name);
            assert!(manager.login_contract(name, &digest, t, &[2;32], t).await.is_err());
        }
    }

    #[tokio::test]
    async fn t015_replay_single_use_and_bounds() {
        let fixture = Fixture::new(140);
        let manager = fixture.manager(PASSWORD, 100);
        let timestamp = now();
        let nonce = [21; 32];
        let wrong = login_digest("wrong-password", timestamp);
        assert!(manager
            .login_contract(USER, &wrong, timestamp, &nonce, timestamp)
            .await
            .is_err());
        let correct = login_digest(PASSWORD, timestamp);
        assert!(manager
            .login_contract(USER, &correct, timestamp, &nonce, timestamp)
            .await
            .is_ok());
        assert!(manager
            .login_contract(USER, &correct, timestamp, &nonce, timestamp)
            .await
            .is_err());
        let previous = timestamp.saturating_sub(1);
        let previous_digest = login_digest(PASSWORD, previous);
        assert!(manager
            .login_contract(USER, &previous_digest, previous, &nonce, timestamp)
            .await
            .is_ok());

        let concurrent_fixture = Fixture::new(141);
        let concurrent = concurrent_fixture.manager(PASSWORD, 100);
        let digest = login_digest(PASSWORD, timestamp);
        let (left, right) = tokio::join!(
            concurrent.login_contract(USER, &digest, timestamp, &nonce, timestamp),
            concurrent.login_contract(USER, &digest, timestamp, &nonce, timestamp),
        );
        assert_eq!(usize::from(left.is_ok()) + usize::from(right.is_ok()), 1);

        let base = Instant::now();
        let guard = LoginReplayGuard::new(2);
        assert!(matches!(guard.reserve(100, 100, base), Reservation::Reserved));
        assert!(matches!(guard.reserve(100, 100, base), Reservation::Reused));
        assert!(matches!(guard.reserve(99, 100, base), Reservation::Reserved));
        assert!(matches!(guard.reserve(98, 100, base), Reservation::Full));
        let later = base + Duration::from_secs(32);
        assert!(matches!(guard.reserve(130, 130, later), Reservation::Reserved));
        assert!(matches!(
            guard.reserve(98, 130, base + Duration::from_secs(32)),
            Reservation::Reserved
        ));
    }

    #[tokio::test]
    async fn t018_login_proof_and_refresh_signature_binding() {
        let fixture = Fixture::new(160);
        let manager = fixture.manager(PASSWORD, 20);
        let timestamp = now();
        let nonce = [33u8; 32];
        let digest = login_digest(PASSWORD, timestamp);
        let result = manager
            .login_contract(USER, &digest, timestamp, &nonce, timestamp)
            .await
            .unwrap();
        let public = URL_SAFE_NO_PAD.decode(&result.proof_public_key).unwrap();
        let proof = URL_SAFE_NO_PAD.decode(&result.server_proof).unwrap();
        assert_eq!(public.len(), 65);
        assert_eq!(public[0], 0x04);
        assert_eq!(proof.len(), 32);
        assert!(p256::ecdsa::VerifyingKey::from_sec1_bytes(&public).is_ok());

        let inner: [u8; 32] = Sha256::digest(PASSWORD.as_bytes()).into();
        let mut key = [0u8; 32];
        Hkdf::<Sha256>::new(Some(&nonce), &inner)
            .expand(b"skv-login-v1/server-proof", &mut key)
            .unwrap();
        let session_hash: [u8; 32] = Sha256::digest(result.session.as_bytes()).into();
        let refresh_hash: [u8; 32] = Sha256::digest(result.refresh_session.as_bytes()).into();
        let timestamp_text = timestamp.to_string();
        let message = test_framed(&[
            b"skv-login-v1",
            USER.as_bytes(),
            timestamp_text.as_bytes(),
            &nonce,
            &session_hash,
            &refresh_hash,
            &public,
        ]);
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
        mac.update(&message);
        assert!(mac.verify_slice(&proof).is_ok());

        let wrong_password = Sha256::digest(b"other-password");
        let mut outer = Sha256::new();
        outer.update(hex(&inner).as_bytes());
        outer.update(timestamp_text.as_bytes());
        let outer_digest: [u8; 32] = outer.finalize().into();
        for bad_key in [wrong_password.as_slice(), outer_digest.as_slice()] {
            let mut attacker = <Hmac<Sha256> as Mac>::new_from_slice(bad_key).unwrap();
            attacker.update(&message);
            let computed = attacker.finalize().into_bytes();
            assert_ne!(computed.as_slice(), proof.as_slice());
        }
        let other_session_hash: [u8; 32] = Sha256::digest(b"other-session").into();
        let other_refresh_hash: [u8; 32] = Sha256::digest(b"other-refresh").into();
        let mut other_public = public.clone();
        other_public[64] ^= 1;
        for (label, mutated) in [
            (
                "user",
                test_framed(&[
                    b"skv-login-v1",
                    b"other-user",
                    timestamp_text.as_bytes(),
                    &nonce,
                    &session_hash,
                    &refresh_hash,
                    &public,
                ]),
            ),
            (
                "time",
                test_framed(&[
                    b"skv-login-v1",
                    USER.as_bytes(),
                    (timestamp + 1).to_string().as_bytes(),
                    &nonce,
                    &session_hash,
                    &refresh_hash,
                    &public,
                ]),
            ),
            (
                "nonce",
                test_framed(&[
                    b"skv-login-v1",
                    USER.as_bytes(),
                    timestamp_text.as_bytes(),
                    &[34u8; 32],
                    &session_hash,
                    &refresh_hash,
                    &public,
                ]),
            ),
            (
                "session",
                test_framed(&[
                    b"skv-login-v1",
                    USER.as_bytes(),
                    timestamp_text.as_bytes(),
                    &nonce,
                    &other_session_hash,
                    &refresh_hash,
                    &public,
                ]),
            ),
            (
                "refresh",
                test_framed(&[
                    b"skv-login-v1",
                    USER.as_bytes(),
                    timestamp_text.as_bytes(),
                    &nonce,
                    &session_hash,
                    &other_refresh_hash,
                    &public,
                ]),
            ),
            (
                "public-key",
                test_framed(&[
                    b"skv-login-v1",
                    USER.as_bytes(),
                    timestamp_text.as_bytes(),
                    &nonce,
                    &session_hash,
                    &refresh_hash,
                    &other_public,
                ]),
            ),
        ] {
            let mut attacker = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
            attacker.update(&mutated);
            assert!(
                attacker.verify_slice(&proof).is_err(),
                "mutated {label} still verified"
            );
        }

        let refresh_nonce = [44u8; 32];
        let refreshed = manager
            .refresh_contract(&result.refresh_session, &refresh_nonce)
            .await
            .unwrap();
        let signature = URL_SAFE_NO_PAD
            .decode(&refreshed.refresh_signature)
            .unwrap();
        assert_eq!(signature.len(), 64);
        let old_hash: [u8; 32] = Sha256::digest(result.refresh_session.as_bytes()).into();
        let new_session_hash: [u8; 32] = Sha256::digest(refreshed.session.as_bytes()).into();
        let returned_refresh_hash: [u8; 32] =
            Sha256::digest(refreshed.refresh_session.as_bytes()).into();
        let refresh_message = test_framed(&[
            b"skv-refresh-v1",
            &refresh_nonce,
            &old_hash,
            &new_session_hash,
            &returned_refresh_hash,
        ]);
        assert!(verify_signature(&public, &refresh_message, &signature));
        for mutated in [
            test_framed(&[
                b"skv-refresh-v1",
                &[45u8; 32],
                &old_hash,
                &new_session_hash,
                &returned_refresh_hash,
            ]),
            test_framed(&[
                b"skv-refresh-v1",
                &refresh_nonce,
                &new_session_hash,
                &new_session_hash,
                &returned_refresh_hash,
            ]),
            test_framed(&[
                b"skv-refresh-v1",
                &refresh_nonce,
                &old_hash,
                &other_session_hash,
                &returned_refresh_hash,
            ]),
            test_framed(&[
                b"skv-refresh-v1",
                &refresh_nonce,
                &old_hash,
                &new_session_hash,
                &other_refresh_hash,
            ]),
            test_framed(&[
                b"skv-challenge-v1",
                &refresh_nonce,
                &old_hash,
                &new_session_hash,
                &returned_refresh_hash,
            ]),
        ] {
            assert!(!verify_signature(&public, &mutated, &signature));
        }
    }

    struct Sink;

    #[async_trait::async_trait]
    impl LoginEventListener for Sink {
        async fn on_login(&self, _event: LoginEvent) {}
    }

    #[tokio::test]
    async fn t019_both_registration_paths_issue_verifiable_proof() {
        for observe in [false, true] {
            let fixture = Fixture::new(180 + u8::from(observe));
            let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut server =
                HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", address.port()));
            let config = serde_json::from_value(serde_json::json!({
                "username": USER, "password": PASSWORD, "signing_key": fixture.encoded(),
            }))
            .unwrap();
            let limits =
                crate::account::AdminLoginRateLimitConfig::new(Duration::from_secs(60), 10)
                    .unwrap();
            if observe {
                register_with_login_listener(&mut server, config, limits, Arc::new(Sink)).unwrap();
            } else {
                register(&mut server, config, limits).unwrap();
            }
            let server = Arc::new(server);
            let task = tokio::spawn(async move {
                let mut connections = JoinSet::new();
                while let Ok((stream, _)) = listener.accept().await {
                    let server = server.clone();
                    connections.spawn(async move {
                        let _ = server.serve_connection(stream).await;
                    });
                }
            });
            let client = reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(10))
                .build()
                .unwrap();
            let timestamp = now();
            let nonce = [55u8; 32];
            let entry: serde_json::Value = client
                .post(format!("http://{address}/account/login"))
                .json(&login_body(USER, PASSWORD, timestamp, &nonce))
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(entry["err"], 0, "observe={observe}: {entry}");
            let result = &entry["result"];
            let public = URL_SAFE_NO_PAD
                .decode(result["proof_public_key"].as_str().unwrap())
                .unwrap();
            let proof = URL_SAFE_NO_PAD
                .decode(result["server_proof"].as_str().unwrap())
                .unwrap();
            assert_eq!(public.len(), 65);
            assert_eq!(proof.len(), 32);
            let inner: [u8; 32] = Sha256::digest(PASSWORD.as_bytes()).into();
            let mut key = [0u8; 32];
            Hkdf::<Sha256>::new(Some(&nonce), &inner)
                .expand(b"skv-login-v1/server-proof", &mut key)
                .unwrap();
            let session_hash: [u8; 32] =
                Sha256::digest(result["session"].as_str().unwrap().as_bytes()).into();
            let refresh_hash: [u8; 32] = Sha256::digest(
                result["refresh_session"].as_str().unwrap().as_bytes(),
            )
            .into();
            let ts = timestamp.to_string();
            let message = test_framed(&[
                b"skv-login-v1",
                USER.as_bytes(),
                ts.as_bytes(),
                &nonce,
                &session_hash,
                &refresh_hash,
                &public,
            ]);
            let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&key).unwrap();
            mac.update(&message);
            assert!(mac.verify_slice(&proof).is_ok());

            let refresh_nonce = [66u8; 32];
            let refreshed: serde_json::Value = client
                .post(format!("http://{address}/account/refresh_session"))
                .bearer_auth(result["refresh_session"].as_str().unwrap())
                .header(
                    "X-SKV-Refresh-Nonce",
                    URL_SAFE_NO_PAD.encode(refresh_nonce),
                )
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            assert_eq!(refreshed["err"], 0, "observe={observe}: {refreshed}");
            let signature = URL_SAFE_NO_PAD
                .decode(refreshed["result"]["refresh_signature"].as_str().unwrap())
                .unwrap();
            let old_hash: [u8; 32] = Sha256::digest(
                result["refresh_session"].as_str().unwrap().as_bytes(),
            )
            .into();
            let new_session_hash: [u8; 32] = Sha256::digest(
                refreshed["result"]["session"].as_str().unwrap().as_bytes(),
            )
            .into();
            let returned_hash: [u8; 32] = Sha256::digest(
                refreshed["result"]["refresh_session"].as_str().unwrap().as_bytes(),
            )
            .into();
            let refresh_message = test_framed(&[
                b"skv-refresh-v1",
                &refresh_nonce,
                &old_hash,
                &new_session_hash,
                &returned_hash,
            ]);
            assert!(verify_signature(&public, &refresh_message, &signature));
            task.abort();
        }
    }

    #[tokio::test]
    async fn t016_login_api_contract() {
        use super::{LOGIN, REFRESH, Loopback};
        use base64::Engine as _;
        use base64::engine::general_purpose::STANDARD;
        use sfo_account::AccountErrorCode;
        use http::{header, StatusCode};
        use serde_json::{Value, json};

        let fixture = Fixture::new(210);
        let manager = fixture.manager(PASSWORD, 100);
        let server = Loopback::start(&manager).await;
        let timestamp = now();
        let nonce = [88u8; 32];
        let nonce_text = URL_SAFE_NO_PAD.encode(nonce);

        async fn post_login(
            server: &Loopback,
            body: Value,
        ) -> (StatusCode, Value) {
            let response = server
                .request(http::Method::POST, LOGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .json(&body)
                .send()
                .await
                .unwrap();
            let status = response.status();
            let body: Value = response.json().await.unwrap();
            (status, body)
        }

        let valid = login_body(USER, PASSWORD, timestamp, &nonce);
        let (status, body) = post_login(&server, valid.clone()).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body["err"], 0, "{body}");
        for field in ["session", "refresh_session", "proof_public_key", "server_proof"] {
            assert!(body["result"][field].is_string(), "missing {field}");
        }
        assert!(!body.to_string().contains(PASSWORD));
        let access = body["result"]["session"].as_str().unwrap().to_owned();
        let refresh = body["result"]["refresh_session"].as_str().unwrap().to_owned();

        let (_, replayed) = post_login(&server, valid.clone()).await;
        assert_ne!(replayed["err"], 0);
        assert!(replayed["result"].is_null());

        let wrong_digest = login_body(USER, "wrong-password", timestamp, &nonce);
        let (_, wrong) = post_login(&server, wrong_digest).await;
        assert_eq!(wrong["err"], Into::<u16>::into(AccountErrorCode::InvalidPassword));
        let unknown = login_body("unknown-account", PASSWORD, timestamp, &nonce);
        let (_, unknown) = post_login(&server, unknown).await;
        assert_eq!(unknown["err"], Into::<u16>::into(AccountErrorCode::InvalidPassword));
        assert_eq!(wrong["msg"], unknown["msg"]);
        assert!(unknown["result"].is_null());

        let inner: [u8; 32] = Sha256::digest(PASSWORD.as_bytes()).into();
        let mut hasher = Sha256::new();
        hasher.update(inner);
        hasher.update(timestamp.to_string().as_bytes());
        let outer: [u8; 32] = hasher.finalize().into();
        let digest: String = outer.iter().map(|byte| format!("{byte:02x}")).collect();
        let cases: Vec<(&str, Value)> = vec![
            (
                "plaintext",
                json!({"user_name":USER,"password":PASSWORD,"timestamp":timestamp,"login_nonce":nonce_text}),
            ),
            (
                "missing-nonce",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp}),
            ),
            (
                "short-nonce",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp,"login_nonce":URL_SAFE_NO_PAD.encode([1u8;31])}),
            ),
            (
                "padded-nonce",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp,"login_nonce":format!("{nonce_text}=")}),
            ),
            (
                "standard-base64-nonce",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp,"login_nonce":STANDARD.encode([251u8;32])}),
            ),
            (
                "missing-timestamp",
                json!({"user_name":USER,"password":digest,"login_nonce":nonce_text}),
            ),
            (
                "negative-timestamp",
                json!({"user_name":USER,"password":digest,"timestamp":-1,"login_nonce":nonce_text}),
            ),
            (
                "float-timestamp",
                json!({"user_name":USER,"password":digest,"timestamp":1.5,"login_nonce":nonce_text}),
            ),
            (
                "string-timestamp",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp.to_string(),"login_nonce":nonce_text}),
            ),
            (
                "millisecond-timestamp",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp*1000,"login_nonce":nonce_text}),
            ),
            (
                "future-timestamp",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp+1,"login_nonce":nonce_text}),
            ),
            (
                "expired-timestamp",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp.saturating_sub(31),"login_nonce":nonce_text}),
            ),
            (
                "unknown-field",
                json!({"user_name":USER,"password":digest,"timestamp":timestamp,"login_nonce":nonce_text,"extra":true}),
            ),
        ];
        for (label, case) in cases {
            let (status, body) = post_login(&server, case).await;
            assert_eq!(status, StatusCode::OK, "{label}");
            assert_ne!(body["err"], 0, "{label}: {body}");
            assert!(body["result"].is_null(), "{label}: {body}");
            assert!(!body.to_string().contains(&access));
        }

        let refresh_url = server.request(http::Method::POST, REFRESH);
        let no_nonce: Value = refresh_url
            .bearer_auth(&refresh)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(no_nonce["err"], Into::<u16>::into(AccountErrorCode::InvalidParam));
        assert!(no_nonce["result"].is_null());
        let bad_nonce: Value = server
            .request(http::Method::POST, REFRESH)
            .bearer_auth(&refresh)
            .header("X-SKV-Refresh-Nonce", URL_SAFE_NO_PAD.encode([2u8; 31]))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(bad_nonce["err"], Into::<u16>::into(AccountErrorCode::InvalidParam));
        assert!(bad_nonce["result"].is_null());
        let refreshed: Value = server
            .request(http::Method::POST, REFRESH)
            .bearer_auth(&refresh)
            .header("X-SKV-Refresh-Nonce", URL_SAFE_NO_PAD.encode([3u8; 32]))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(refreshed["err"], 0, "{refreshed}");
        assert!(refreshed["result"]["refresh_signature"].is_string());
        assert!(!refreshed.to_string().contains(&access));
        assert!(!format!("{wrong:?} {unknown:?}").contains(PASSWORD));
    }

}
