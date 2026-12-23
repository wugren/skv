use std::{
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
    time::{SystemTime, UNIX_EPOCH},
};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::StatusCode;
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use sfo_account::AccountErrorCode;
use skv_server::{
    HttpServerConfig, HyperHttpServer,
    account::{self, AdminAccountConfig, AdminLoginRateLimitConfig},
};
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};

use super::super::*;
use crate::{
    admin_api,
    audit::AuditQuery,
    key_management::{KdfParams, KeyStore, LoadMode, LocalSecret, VaultSession},
    storage::ServiceStorage,
};

mod alarms;
mod login_contract;
mod client_credentials;
#[cfg(target_os = "linux")]
mod keys;
mod notifications;
mod overview;
mod private_keys;
mod sign_logs;
mod vault;
mod vault_unlock;
#[path = "../../../../tests/support/channel.rs"]
mod channel;

const USER: &str = "example-operator";
const PASSWORD: &str = "demo-secret-for-016";
const ROUTE: &str = "/api/admin/v1/audit-events";
const VAULT_PASSPHRASE: &[u8] = b"synthetic key vault";
const WAIT: Duration = Duration::from_secs(20);

struct Service {
    url: String,
    client: Client,
    task: Option<JoinHandle<()>>,
    storage: Arc<ServiceStorage>,
    retry: Option<JoinHandle<()>>,
    keys: Option<Arc<Mutex<KeyStore>>>,
    vault: Weak<VaultSession>,
    dir: Arc<tempfile::TempDir>,
    login_next: Mutex<u64>,
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn b64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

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
        "login_nonce": b64url(nonce),
    })
}

impl Drop for Service {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Some(retry) = &self.retry {
            retry.abort();
        }
    }
}

fn der() -> Vec<u8> {
    SigningKey::from_bytes(&[98; 32])
        .to_pkcs8_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

fn database(dir: &Path) -> PathBuf {
    dir.join("storage").join("test.sqlite3")
}

fn test_vault_path(dir: &Path) -> PathBuf {
    if cfg!(windows) {
        dir.join("private").join("vault.skv")
    } else {
        dir.join("vault.skv")
    }
}

fn load_keys(dir: &Path) -> Arc<Mutex<KeyStore>> {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = test_vault_path(dir);
    let secret = LocalSecret::new(VAULT_PASSPHRASE.to_vec());
    let store = if path.exists() {
        KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret).unwrap()
    } else {
        #[cfg(windows)]
        {
            KeyStore::initialize_deferred(&path, secret, KdfParams::default()).unwrap()
        }
        #[cfg(not(windows))]
        {
            KeyStore::load_local_keys(&path, LoadMode::InitializeNew, secret).unwrap()
        }
    };
    Arc::new(Mutex::new(store))
}

impl Service {
    async fn start(limit: usize, ready: bool) -> Self {
        Self::start_in(Arc::new(tempfile::tempdir().unwrap()), limit, ready, false).await
    }

    async fn start_with_keys(limit: usize, ready: bool) -> Self {
        Self::start_in(Arc::new(tempfile::tempdir().unwrap()), limit, ready, true).await
    }

    async fn start_with_keys_in(dir: Arc<tempfile::TempDir>, limit: usize, ready: bool) -> Self {
        Self::start_in(dir, limit, ready, true).await
    }

    async fn start_in(
        dir: Arc<tempfile::TempDir>,
        limit: usize,
        ready: bool,
        with_keys: bool,
    ) -> Self {
        Self::start_with_source(dir, limit, ready, with_keys, true).await
    }

    async fn start_private_vault_in(
        dir: Arc<tempfile::TempDir>,
        limit: usize,
        ready: bool,
    ) -> Self {
        let vault_path = dir.path().join("private").join("vault.skv");
        Self::start_with_vault(dir, limit, ready, false, true, vault_path).await
    }

    async fn start_with_source(
        dir: Arc<tempfile::TempDir>,
        limit: usize,
        ready: bool,
        with_keys: bool,
        signing_events_connected: bool,
    ) -> Self {
        let vault_path = dir.path().join("vault.skv");
        Self::start_with_vault(
            dir,
            limit,
            ready,
            with_keys,
            signing_events_connected,
            vault_path,
        )
        .await
    }

    async fn start_with_vault(
        dir: Arc<tempfile::TempDir>,
        limit: usize,
        ready: bool,
        with_keys: bool,
        signing_events_connected: bool,
        vault_path: PathBuf,
    ) -> Self {
        if ready {
            std::fs::create_dir_all(dir.path().join("storage")).unwrap();
        }

        let config: AdminAccountConfig = serde_json::from_value(json!({
            "username": USER, "password": PASSWORD, "signing_key": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der()),
        }))
        .unwrap();
        let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(300), limit).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", addr.port()));
        let storage = Arc::new(ServiceStorage::new(&database(dir.path())));
        let keys = with_keys.then(|| load_keys(dir.path()));
        let vault = Arc::new(match keys.clone() {
            Some(store) => VaultSession::from_shared(vault_path, store),
            None => VaultSession::new(vault_path, KdfParams::default()),
        });
        let channel = admin_api::register(
            &mut server,
            config,
            limits,
            storage.clone(),
            vault.clone(),
            admin_api::RuntimeInfo {
                signing_events_connected,
                version: env!("CARGO_PKG_VERSION"),
                environment: None,
                region: None,
                pid: std::process::id(),
                started_at_ms: 0,
                listener_address: format!("127.0.0.1:{}", addr.port()),
            },
        )
        .unwrap();
        let retry = storage.start().await;
        assert_eq!(storage.audit.get().is_some(), ready);
        if ready {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while storage.logs.get().is_none() {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "storage did not initialize in time"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        drop(listener);
        let task = crate::transport_http::run(server, addr, move |ws| channel.clone().serve(ws))
            .await
            .unwrap();
        Self {
            dir,
            storage,
            retry,
            keys,
            vault: Arc::downgrade(&vault),
            url: format!("http://{addr}"),
            task: Some(task),
            // The shared listener detaches accepted connections. Idle keep-alives
            // would retain the old store during stop/restart tests.
            client: Client::builder()
                .no_proxy()
                .pool_max_idle_per_host(0)
                .timeout(WAIT)
                .build()
                .unwrap(),
            login_next: Mutex::new(0),
        }
    }

    fn keys(&self) -> Arc<Mutex<KeyStore>> {
        self.keys.clone().unwrap()
    }

    async fn stop(mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
            let _ = task.await;
        }
        if let Some(retry) = self.retry.take() {
            retry.abort();
            let _ = retry.await;
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while self.vault.strong_count() > 0
            || self.keys.as_ref().is_some_and(|keys| Arc::strong_count(keys) > 1)
        {
            assert!(
                tokio::time::Instant::now() < deadline,
                "request handlers still hold the key store"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(self.keys.take());
    }

    fn post(&self) -> RequestBuilder {
        self.client
            .post(format!("{}/account/login", self.url))
            .header("X-Real-IP", "192.0.2.17")
    }

    fn next_login_timestamp(&self) -> u64 {
        let now = now_secs();
        let mut next = self.login_next.lock().unwrap();
        if *next == 0 || *next > now || *next + 29 < now {
            *next = now;
        }
        let timestamp = *next;
        *next = next.saturating_sub(1);
        timestamp
    }

    async fn login(&self, ok: bool) -> Value {
        let password = if ok { PASSWORD } else { "wrong-example" };
        let timestamp = self.next_login_timestamp();
        let res = self
            .post()
            .json(&login_body(USER, password, timestamp, &[7; 32]))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let data: Value = res.json().await.unwrap();
        assert_eq!(data["err"] == 0, ok);
        if !ok {
            assert!(data["result"].is_null());
        }
        data["result"].clone()
    }

    async fn use_pair(&self, pair: &Value) {
        let info: Value = self
            .client
            .get(format!("{}/account/get_account_info", self.url))
            .bearer_auth(access(pair))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(info["result"]["subject"], "admin");
        let refreshed: Value = self
            .client
            .post(format!("{}/account/refresh_session", self.url))
            .bearer_auth(pair["refresh_session"].as_str().unwrap())
            .header("X-SKV-Refresh-Nonce", b64url(&[3; 32]))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(refreshed["err"], 0);
        assert!(refreshed["result"]["session"].is_string());
        assert!(refreshed["result"]["refresh_signature"].is_string());
    }

    fn get(&self, params: &str) -> RequestBuilder {
        self.client.get(format!("{}{ROUTE}?{params}", self.url))
    }

    async fn page(&self, pair: &Value, params: &str) -> Value {
        let res = self
            .get(params)
            .bearer_auth(access(pair))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        assert_eq!(res.headers()["cache-control"], "no-store");
        res.json().await.unwrap()
    }

    async fn records(&self, pair: &Value, count: usize) -> Value {
        // The first read, without polling, must include the completed writes.
        let page = self.page(pair, "limit=200").await;
        assert_eq!(page["entries"].as_array().unwrap().len(), count);
        page
    }
}

fn access(pair: &Value) -> &str {
    pair["session"].as_str().unwrap()
}

#[tokio::test]
async fn t002_direct_query_matches_http() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;
    service.login(false).await;
    service.login(false).await;
    service.records(&pair, 3).await;
    let log = service.storage.audit.get().unwrap().clone();
    let mut before = None;
    for more in [true, false] {
        let direct = log
            .query(AuditQuery {
                actor: Some(AuditActor::Unknown),
                action: Some(AuditAction::AdminLoginFailed),
                limit: 1,
                before_seq: before,
            })
            .await
            .unwrap();
        let mut params = "actor=unknown&action=admin_login_failed&limit=1".to_string();
        if let Some(cursor) = before {
            params.push_str(&format!("&before_seq={cursor}"));
        }
        let page = service.page(&pair, &params).await;
        let row = &direct.entries[0];
        assert_eq!(
            page,
            json!({"entries":[{
            "recorded_at_ms":row.recorded_at_ms, "actor":row.actor.encode().unwrap(),
            "action":row.action.code(),"object":row.object.as_ref().unwrap().encode(),
            "source":row.source.as_ref().unwrap().to_string()
        }],"next_before_seq":direct.next_before_seq})
        );
        before = direct.next_before_seq;
        assert_eq!(before.is_some(), more);
    }
    let empty = service
        .page(
            &pair,
            "actor=admin%3Aadmin&action=admin_login_failed&limit=200",
        )
        .await;
    assert_eq!(empty["entries"], json!([]));
    for params in [
        "limit=0",
        "limit=201",
        "limit=1&before_seq=0",
        "limit=1&action=bad",
        "actor=unknown",
        "limit=1&object=key",
    ] {
        let response = service
            .get(params)
            .bearer_auth(access(&pair))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    let write = service
        .client
        .post(format!("{}{ROUTE}", service.url))
        .bearer_auth(access(&pair))
        .json(&json!({"action":"admin_login"}))
        .send()
        .await
        .unwrap();
    assert!(!write.status().is_success());
    service.records(&pair, 3).await;
    // A separate caller with the same audit handle is visible to HTTP immediately.
    log.record(AuditEvent {
        actor: AuditActor::Administrator("admin".into()),
        action: AuditAction::AdminLogout,
        object: Some(AuditObject::ManagementAccount),
        source_ip: None,
    })
    .await
    .unwrap();
    let shared = service.page(&pair, "action=admin_logout&limit=1").await;
    assert_eq!(shared["entries"][0]["action"], "admin_logout");
}

#[tokio::test]
async fn t004_protected() {
    use crate::client_credentials::{
        self, ClientId, CredentialPolicy, Environment, Expiry, IssueRequest,
    };

    let service = Service::start(8, true).await;
    let pair = service.login(true).await;
    service.records(&pair, 1).await;
    let manager = service
        .storage
        .credentials()
        .await
        .unwrap();
    let issued = manager
        .issue(IssueRequest {
            client_id: ClientId([12; 16]),
            environment: Environment::Production,
            label: "demo client".into(),
            issued_by: "demo-admin".into(),
            expiry: Expiry::Default,
            policy: CredentialPolicy::default(),
        })
        .await
        .unwrap();
    let (id, secret) = client_credentials::parse_token(issued.expose_token()).unwrap();
    assert!(
        manager
            .verify_login(id, secret, Some(Ipv4Addr::LOCALHOST.into()))
            .await
            .is_ok()
    );
    let expired = encode(&Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":1,"exp":901,"data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der())).unwrap();
    let get = || service.get("limit=10");
    for req in [
        get(),
        get().bearer_auth("invalid"),
        get().bearer_auth(expired),
        get().bearer_auth(pair["refresh_session"].as_str().unwrap()),
        get().bearer_auth(issued.expose_token()),
        get().bearer_auth(access(&pair)).bearer_auth("invalid"),
    ] {
        let res = req.send().await.unwrap();
        assert_eq!(res.status(), StatusCode::UNAUTHORIZED);
        assert!(!res.text().await.unwrap().contains("entries"));
    }
}

#[tokio::test]
async fn t005_login_outcomes() {
    let service = Service::start(10, true).await;
    let pair = service.login(true).await;
    service.login(false).await;
    let page = service.records(&pair, 2).await;
    let records = &page["entries"];
    assert_eq!(records[0]["actor"], "unknown");
    assert_eq!(records[0]["action"], "admin_login_failed");
    assert_eq!(records[1]["actor"], "admin:admin");
    assert_eq!(records[1]["action"], "admin_login");
    for row in records.as_array().unwrap() {
        assert_eq!(row["object"], "management_account");
        assert_eq!(row["source"], "127.0.0.0/24");
    }
    for secret in [
        USER,
        PASSWORD,
        "wrong-example",
        access(&pair),
        pair["refresh_session"].as_str().unwrap(),
    ] {
        assert!(!page.to_string().contains(secret));
    }
}

#[tokio::test]
async fn t007_early_rejections() {
    let service = Service::start(3, true).await;
    let pair = service.login(true).await;
    service.use_pair(&pair).await;
    for (body, code) in [
        ("{".to_owned(), AccountErrorCode::InvalidParam),
        ("x".repeat(65537), AccountErrorCode::InvalidParam),
        ("{}".into(), AccountErrorCode::TooManyRequests),
    ] {
        let res = service.post().body(body).send().await.unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let data: Value = res.json().await.unwrap();
        let expected: u16 = code.into();
        assert_eq!(data["err"], expected);
    }
    let page = service.records(&pair, 4).await;
    for row in &page["entries"].as_array().unwrap()[..3] {
        assert_eq!(row["action"], "admin_login_failed");
        assert_eq!(row["actor"], "unknown");
        assert_eq!(row["source"], "127.0.0.0/24");
    }
    assert_eq!(page["entries"][3]["action"], "admin_login");
}

#[tokio::test]
async fn t006_database_unavailable_then_recovers() {
    let mut service = Service::start(10, false).await;
    let pair = service.login(true).await;
    service.use_pair(&pair).await;
    service.login(false).await;
    let response = service
        .get("limit=10")
        .bearer_auth(access(&pair))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    std::fs::create_dir(service.dir.path().join("storage")).unwrap();
    timeout(WAIT, service.retry.take().unwrap())
        .await
        .unwrap()
        .unwrap();
    // Attempts before readiness must never be replayed.
    service.records(&pair, 0).await;
    let (next, _) = futures_util::future::join(service.login(true), service.login(false)).await;
    service.use_pair(&next).await;
    let page = service.records(&pair, 2).await;
    let rows = page["entries"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .filter(|e| e["actor"] == "admin:admin" && e["action"] == "admin_login")
            .count(),
        1
    );
    assert_eq!(
        rows.iter()
            .filter(|e| e["actor"] == "unknown" && e["action"] == "admin_login_failed")
            .count(),
        1
    );
}

#[tokio::test]
async fn t006_direct_write_deadline_and_recovery() {
    let service = Service::start(10, true).await;
    let pool = &service.storage.pool;
    let pair = service.login(true).await;
    service.records(&pair, 1).await;

    // Keep SQLite's writer lock across the login response. Then exhaust the pool
    // to check the same deadline before a connection can be acquired.
    let tx = pool.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let login = timeout(Duration::from_secs(8), service.login(true))
        .await
        .unwrap();
    service.use_pair(&login).await;
    tx.rollback().await.unwrap();
    let mut held = Vec::new();
    for _ in 0..pool.options().get_max_connections() {
        held.push(pool.acquire().await.unwrap());
    }
    let listener = LoginAudit::new(service.storage.clone());
    let start = tokio::time::Instant::now();
    timeout(
        Duration::from_secs(2),
        listener.on_login(LoginEvent {
            outcome: LoginOutcome::Failed,
            source_ip: None,
        }),
    )
    .await
    .expect("listener must not wait for the 3s pool timeout");
    assert!(start.elapsed() >= WRITE_TIMEOUT);
    let other = timeout(Duration::from_secs(8), service.login(true))
        .await
        .unwrap();
    service.use_pair(&other).await;
    service.login(false).await;
    drop(held);

    // A timed-out lock wait may have committed once, never twice.
    let page = service.page(&pair, "limit=200").await;
    let n = page["entries"].as_array().unwrap().len();
    assert!((1..=2).contains(&n));
    assert!(
        page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|row| row["action"] == "admin_login")
    );
    service.login(true).await;
    service.records(&pair, n + 1).await;
}

#[tokio::test]
async fn t006_insert_failure_keeps_login_working() {
    let service = Service::start(10, true).await;
    let pool = &service.storage.pool;
    sqlx::query(
        "CREATE TRIGGER fail_insert BEFORE INSERT ON skv_audit_events
        BEGIN SELECT RAISE(ABORT, 'demo database detail'); END",
    )
    .execute(pool)
    .await
    .unwrap();
    let pair = service.login(true).await;
    service.use_pair(&pair).await;
    service.login(false).await;
    service.records(&pair, 0).await;
    sqlx::query("DROP TRIGGER fail_insert")
        .execute(pool)
        .await
        .unwrap();
    service.login(true).await;
    service.records(&pair, 1).await;
}

#[tokio::test]
async fn t009_concurrent_attempts() {
    use std::cell::RefCell;

    tokio::task_local! {
        static OBSERVED: RefCell<Vec<LoginEvent>>;
    }
    struct Forward(LoginAudit);
    #[async_trait::async_trait]
    impl LoginEventListener for Forward {
        async fn on_login(&self, event: LoginEvent) {
            OBSERVED.with(|events| events.borrow_mut().push(event));
            self.0.on_login(event).await;
        }
    }

    let dir = tempfile::tempdir().unwrap();

    let config = serde_json::from_value(json!({
        "username": USER, "password": PASSWORD, "signing_key": base64::Engine::encode(&base64::engine::general_purpose::STANDARD, der()),
    }))
    .unwrap();
    let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 12).unwrap();
    let storage = Arc::new(ServiceStorage::new(&dir.path().join("test.sqlite3")));
    storage.initialize().await.unwrap();
    let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", 0));
    account::register_with_login_listener(
        &mut server,
        config,
        limits,
        Arc::new(Forward(LoginAudit::new(storage.clone()))),
    )
    .unwrap();
    let server = Arc::new(server);

    // Each one-request socket identifies one attempt independently of completion order.
    // All connections share the same router, session policy, listener and audit log.
    let attempts = [true, false, true, false, false];
    let base = now_secs();
    let requests = attempts.into_iter().enumerate().map(|(index, ok)| {
        let server = server.clone();
        async move {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            let serve = async {
                let (stream, _) = listener.accept().await.unwrap();
                OBSERVED
                    .scope(RefCell::default(), async {
                        server.serve_connection(stream).await.unwrap();
                        OBSERVED.with(|events| events.take())
                    })
                    .await
            };
            let post = async {
                let password = if ok { PASSWORD } else { "wrong-example" };
                let timestamp = base.saturating_sub(index as u64);
                let nonce = [index as u8; 32];
                let response = Client::builder()
                    .no_proxy()
                    .build()
                    .unwrap()
                    .post(format!("http://{addr}/account/login"))
                    .header("Connection", "close")
                    .json(&login_body(USER, password, timestamp, &nonce))
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), StatusCode::OK);
                response.json::<Value>().await.unwrap()
            };
            let (observed, response) = futures_util::future::join(serve, post).await;
            assert_eq!(response["err"] == 0, ok);
            let expected = if ok {
                LoginOutcome::Succeeded { subject: "admin" }
            } else {
                LoginOutcome::Failed
            };
            assert_eq!(
                observed,
                [LoginEvent {
                    outcome: expected,
                    source_ip: Some(Ipv4Addr::LOCALHOST.into()),
                }]
            );
        }
    });
    timeout(WAIT, futures_util::future::join_all(requests))
        .await
        .unwrap();
    drop(server);
    let page = storage
        .audit
        .get()
        .unwrap()
        .query(AuditQuery {
            actor: None,
            action: None,
            limit: 200,
            before_seq: None,
        })
        .await
        .unwrap();
    assert_eq!(page.entries.len(), attempts.len());
    let mut successes = 0;
    for row in page.entries {
        match row.action {
            AuditAction::AdminLogin => {
                assert_eq!(row.actor, AuditActor::Administrator("admin".into()));
                successes += 1;
            }
            AuditAction::AdminLoginFailed => assert_eq!(row.actor, AuditActor::Unknown),
            _ => panic!("unexpected audit action"),
        }
    }
    assert_eq!(successes, attempts.into_iter().filter(|ok| *ok).count());
}

#[tokio::test]
async fn t052_restore_fix025_decoded_package_limit() {
    let service = Service::start_with_keys(8, true).await;
    let pair = service.login(true).await;
    use crate::key_management::{KeyAlgorithm, NewKeyMetadata};

    let keys = service.keys();
    keys.lock().unwrap().create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
        alias: "keep-on-rejection".into(), comment: None,
    }).unwrap();
    let before = keys.lock().unwrap().list_keys().unwrap();
    let vault = test_vault_path(service.dir.path());
    let stored = std::fs::read(&vault).unwrap();
    let unchanged = || {
        assert_eq!(keys.lock().unwrap().list_keys().unwrap(), before);
        assert!(std::fs::read(&vault).unwrap() == stored, "vault file changed on rejection");
    };

    // Reject invalid offers before receiving data or creating a temporary bundle.
    let mut channel = channel::Channel::connect(&service.url, &pair).await.unwrap();
    for (meta, bytes, expected) in [
        (1, 32 * 1024 * 1024 + 1, StatusCode::PAYLOAD_TOO_LARGE),
        (16 * 1024 * 1024 + 1, 32 * 1024 * 1024, StatusCode::PAYLOAD_TOO_LARGE),
        (1, 0, StatusCode::BAD_REQUEST),
        (0, 1, StatusCode::BAD_REQUEST),
    ] {
        let status = timeout(WAIT, channel.offer("vault.restore", meta, bytes)).await.unwrap();
        assert_eq!(status, expected);
        unchanged();
    }
    assert!(service.storage.audit.get().unwrap().query(AuditQuery {
        actor: None, action: Some(AuditAction::VaultRestore),
        before_seq: None, limit: 10,
    }).await.unwrap().entries.is_empty());
}
