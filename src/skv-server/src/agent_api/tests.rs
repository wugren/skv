mod http_cases;
mod notifications;

use std::collections::{BTreeSet, HashSet};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use ed25519_dalek::{Signer as _, SigningKey as Ed25519SigningKey, Verifier as _, pkcs8::EncodePrivateKey};
use ::http::{HeaderMap, StatusCode, header};
use p256::ecdsa::{Signature as P256Signature, SigningKey as P256SigningKey};
use reqwest::Client;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sfo_http::http_server::HttpServerConfig;
use skv_server::HyperHttpServer;
use skv_server::account::{AdminAccountConfig, AdminLoginRateLimitConfig};
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};

use super::bindings::{BindingError, BindingStore, GrantKey, LeaseError};
use super::protocol::{self, ProtocolError};
use super::*;
use crate::admin_api::{self, RuntimeInfo};
use crate::audit::{AuditAction, AuditActor, AuditObject, AuditQuery};
use crate::client_credentials::{
    self, AkId, AllowedKeys, ClientCredential, ClientId, CredentialPolicy, Environment, Expiry,
    IssueRequest, Scopes,
};
use crate::key_management::{
    KeyAlgorithm, KeyId, KeyInfo, NewManagedKeyMetadata, SshSignatureAlgorithm, VaultUnlockOperation,
};
use crate::logging::{LogFilter, Outcome as LogOutcome, SignQuery};
use crate::storage::ServiceStorage;

const USER: &str = "agent-admin";
const PASSWORD: &str = "synthetic-agent-admin-password";
const VAULT_PASS: &[u8] = b"synthetic agent vault";
const WAIT: Duration = Duration::from_secs(20);

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn admin_der() -> Vec<u8> {
    Ed25519SigningKey::from_bytes(&[98; 32])
        .to_pkcs8_der()
        .unwrap()
        .as_bytes()
        .to_vec()
}

struct TestService {
    url: String,
    addr: std::net::SocketAddr,
    client: Client,
    task: Option<JoinHandle<()>>,
    retry: Option<JoinHandle<()>>,
    storage: Arc<ServiceStorage>,
    vault: Arc<VaultSession>,
    dir: tempfile::TempDir,
    login_next: Mutex<u64>,
}

impl Drop for TestService {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
        if let Some(retry) = &self.retry {
            retry.abort();
        }
    }
}

impl TestService {
    async fn start(unlock: bool) -> Self {
        Self::start_with_vault(unlock, false).await
    }

    async fn start_poisoned_vault() -> Self {
        Self::start_with_vault(false, true).await
    }

    async fn start_with_vault(unlock: bool, poison_vault: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("storage")).unwrap();
        let config: AdminAccountConfig = serde_json::from_value(json!({
            "username": USER,
            "password": PASSWORD,
            "signing_key": STANDARD.encode(admin_der()),
        }))
        .unwrap();
        let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(300), 20).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", addr.port()));
        let storage = Arc::new(ServiceStorage::new(&dir.path().join("storage").join("test.sqlite3")));
        let vault_path = dir.path().join("data").join("vault.skv");
        let vault = if poison_vault {
            let store = crate::key_management::KeyStore::initialize_deferred(
                &vault_path,
                crate::key_management::LocalSecret::new(VAULT_PASS.to_vec()),
                crate::key_management::KdfParams::default(),
            )
            .unwrap();
            let store = Arc::new(Mutex::new(store));
            let poisoned = store.clone();
            let _ = std::thread::spawn(move || {
                let _guard = poisoned.lock().unwrap();
                panic!("intentional vault store poison");
            })
            .join();
            Arc::new(VaultSession::from_shared(vault_path, store))
        } else {
            Arc::new(VaultSession::new(
                vault_path,
                crate::key_management::KdfParams::default(),
            ))
        };
        if unlock {
            vault
                .submit(
                    VaultUnlockOperation::Initialize,
                    crate::key_management::LocalSecret::new(VAULT_PASS.to_vec()),
                )
                .unwrap();
        }
        admin_api::register(
            &mut server,
            config,
            limits,
            storage.clone(),
            vault.clone(),
            RuntimeInfo {
                version: env!("CARGO_PKG_VERSION"),
                environment: None,
                region: None,
                pid: std::process::id(),
                started_at_ms: 0,
                listener_address: format!("127.0.0.1:{}", addr.port()),
                signing_events_connected: false,
            },
        )
        .unwrap();
        let retry = storage.start().await;
        let deadline = tokio::time::Instant::now() + WAIT;
        while storage.audit.get().is_none() || storage.logs.get().is_none() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "test storage did not initialize"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let server = Arc::new(server);
        let task = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let server = server.clone();
                connections.spawn(async move {
                    let _ = server.serve_connection(stream).await;
                });
            }
        });
        Self {
            url: format!("http://{addr}"),
            addr,
            client: Client::builder().no_proxy().timeout(WAIT).build().unwrap(),
            task: Some(task),
            retry,
            storage,
            vault,
            dir,
            login_next: Mutex::new(now_secs()),
        }
    }

    async fn add_key(&self, algorithm: KeyAlgorithm, comment: Option<&str>, expires: Option<u64>) -> KeyInfo {
        let vault = self.vault.clone();
        let comment = comment.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            vault
                .with_store(|store| {
                    store.create_managed_key(
                        algorithm,
                        NewManagedKeyMetadata {
                            comment,
                            purpose: None,
                            expires,
                        },
                    )
                })
                .unwrap()
        })
        .await
        .unwrap()
    }

    async fn make_vault_locked(&self) {
        let path = self.vault.path().to_path_buf();
        tokio::task::spawn_blocking(move || {
            let session = crate::key_management::VaultSession::new(
                path,
                crate::key_management::KdfParams::default(),
            );
            session
                .submit(
                    VaultUnlockOperation::Initialize,
                    crate::key_management::LocalSecret::new(VAULT_PASS.to_vec()),
                )
                .unwrap();
            session
                .with_store(|store| {
                    store.create_managed_key(
                        KeyAlgorithm::Ed25519,
                        NewManagedKeyMetadata {
                            comment: None,
                            purpose: None,
                            expires: None,
                        },
                    )
                })
                .unwrap();
        })
        .await
        .unwrap();
        assert_eq!(
            self.vault.state(),
            crate::key_management::VaultState::Locked
        );
    }

    async fn issue(
        &self,
        scopes: Scopes,
        keys: &[KeyId],
        expiry: Option<Expiry>,
        cidrs: &[&str],
    ) -> String {
        let policy = CredentialPolicy {
            scopes,
            allowed_keys: AllowedKeys::Only(keys.iter().copied().collect()),
            allowed_cidrs: cidrs.iter().map(|text| text.parse().unwrap()).collect(),
            device_id: None,
            rate_limit: None,
            ..CredentialPolicy::default()
        };
        let issued = self
            .storage
            .credentials()
            .await
            .unwrap()
            .issue(IssueRequest {
                client_id: client_credentials::random_client_id().unwrap(),
                environment: Environment::Development,
                label: "agent-test".into(),
                issued_by: "admin".into(),
                expiry: expiry.unwrap_or(Expiry::Default),
                policy,
            })
            .await
            .unwrap();
        issued.expose_token().to_owned()
    }

    async fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        headers: &[(&str, &str)],
        body: Option<String>,
    ) -> (StatusCode, HeaderMap, Value) {
        let mut builder = self.client.request(method, format!("{}{}", self.url, path));
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        if let Some(body) = body {
            builder = builder.body(body);
        }
        let response = builder.send().await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.bytes().await.unwrap_or_default();
        let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, headers, value)
    }

    async fn post_json(
        &self,
        path: &str,
        token: &str,
        body: &Value,
    ) -> (StatusCode, HeaderMap, Value) {
        self.request(
            reqwest::Method::POST,
            path,
            &[
                ("authorization", &format!("Bearer {token}")),
                ("content-type", "application/json"),
            ],
            Some(body.to_string()),
        )
        .await
    }

    async fn get_keys(&self, token: &str) -> (StatusCode, HeaderMap, Value) {
        self.request(
            reqwest::Method::GET,
            "/api/agent/v1/keys",
            &[("authorization", &format!("Bearer {token}"))],
            None,
        )
        .await
    }

    async fn admin_token(&self) -> String {
        let timestamp = {
            let mut next = self.login_next.lock().unwrap();
            let value = *next;
            *next = next.saturating_sub(1);
            value
        };
        let inner: [u8; 32] = Sha256::digest(PASSWORD.as_bytes()).into();
        let mut hasher = Sha256::new();
        hasher.update(inner);
        hasher.update(timestamp.to_string().as_bytes());
        let outer: [u8; 32] = hasher.finalize().into();
        let digest: String = outer.iter().map(|byte| format!("{byte:02x}")).collect();
        let body = json!({
            "user_name": USER,
            "password": digest,
            "timestamp": timestamp,
            "login_nonce": b64(&[29u8; 32]),
        });
        let (status, _, value) = self
            .request(
                reqwest::Method::POST,
                "/account/login",
                &[("content-type", "application/json")],
                Some(body.to_string()),
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        value["result"]["session"]
            .as_str()
            .expect("admin login must return a session")
            .to_owned()
    }
}

fn ssh_string(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn ssh_mpint(out: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes.iter().position(|byte| *byte != 0).unwrap_or(bytes.len());
    let trimmed = &bytes[start..];
    if trimmed.first().is_some_and(|byte| byte & 0x80 != 0) {
        let mut value = Vec::with_capacity(trimmed.len() + 1);
        value.push(0);
        value.extend_from_slice(trimmed);
        ssh_string(out, &value);
    } else {
        ssh_string(out, trimmed);
    }
}

enum HostKey {
    Ed25519(Ed25519SigningKey),
    Ecdsa(P256SigningKey),
}

impl HostKey {
    fn new_ed25519(seed: u8) -> Self {
        Self::Ed25519(Ed25519SigningKey::from_bytes(&[seed; 32]))
    }

    fn new_ecdsa(seed: u8) -> Self {
        loop {
            let mut secret = [0u8; 32];
            secret[31] = seed;
            secret[0] = seed.wrapping_mul(7).wrapping_add(1);
            if let Ok(key) = P256SigningKey::from_slice(&secret) {
                return Self::Ecdsa(key);
            }
        }
    }

    fn blob(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Ed25519(key) => {
                ssh_string(&mut out, b"ssh-ed25519");
                ssh_string(&mut out, key.verifying_key().as_bytes());
            }
            Self::Ecdsa(key) => {
                ssh_string(&mut out, b"ecdsa-sha2-nistp256");
                ssh_string(&mut out, b"nistp256");
                ssh_string(
                    &mut out,
                    key.verifying_key().to_encoded_point(false).as_bytes(),
                );
            }
        }
        out
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Ed25519(key) => {
                let signature = key.sign(data);
                ssh_string(&mut out, b"ssh-ed25519");
                ssh_string(&mut out, &signature.to_bytes());
            }
            Self::Ecdsa(key) => {
                let signature: P256Signature = key.sign(data);
                let bytes = signature.to_bytes();
                let mut inner = Vec::new();
                ssh_mpint(&mut inner, &bytes[..32]);
                ssh_mpint(&mut inner, &bytes[32..]);
                ssh_string(&mut out, b"ecdsa-sha2-nistp256");
                ssh_string(&mut out, &inner);
            }
        }
        out
    }
}

fn login_data(
    session_id: &[u8],
    username: &str,
    key: &KeyInfo,
    host_key: Option<&[u8]>,
) -> Vec<u8> {
    login_data_with_algorithm(session_id, username, key, host_key, key.algorithm.name())
}

fn login_data_with_algorithm(
    session_id: &[u8],
    username: &str,
    key: &KeyInfo,
    host_key: Option<&[u8]>,
    algorithm: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    ssh_string(&mut out, session_id);
    out.push(50);
    ssh_string(&mut out, username.as_bytes());
    ssh_string(&mut out, b"ssh-connection");
    ssh_string(
        &mut out,
        if host_key.is_some() {
            b"publickey-hostbound-v00@openssh.com"
        } else {
            b"publickey"
        },
    );
    out.push(1);
    ssh_string(&mut out, algorithm.as_bytes());
    ssh_string(&mut out, &key.public_key);
    if let Some(host_key) = host_key {
        ssh_string(&mut out, host_key);
    }
    out
}

fn bind_body(host_key: &HostKey, session_id: &[u8], signature: &[u8], forwarding: bool) -> Value {
    json!({
        "host_key_blob": b64(&host_key.blob()),
        "ssh_session_id": b64(session_id),
        "host_signature": b64(signature),
        "is_forwarding": forwarding,
    })
}

fn sign_body(binding_id: &str, key: &KeyInfo, data: &[u8], flags: u32) -> Value {
    json!({
        "binding_id": binding_id,
        "public_key_blob": b64(&key.public_key),
        "data": b64(data),
        "flags": flags,
    })
}

async fn create_binding(
    service: &TestService,
    token: &str,
    host_key: &HostKey,
    session_id: &[u8],
) -> String {
    let signature = host_key.sign(session_id);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/bindings",
            token,
            &bind_body(host_key, session_id, &signature, false),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "binding failed: {value}");
    value["result"]["binding_id"].as_str().unwrap().to_owned()
}

fn verify_ed25519(key: &KeyInfo, data: &[u8], signature_blob: &[u8]) -> bool {
    let mut cursor = TestCursor::new(&key.public_key);
    assert_eq!(cursor.string().unwrap(), b"ssh-ed25519");
    let raw = cursor.string().unwrap();
    assert!(cursor.finish());
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(raw.try_into().unwrap()).unwrap();
    let mut sig_cursor = TestCursor::new(signature_blob);
    assert_eq!(sig_cursor.string().unwrap(), b"ssh-ed25519");
    let sig = sig_cursor.string().unwrap();
    assert!(sig_cursor.finish());
    verifying
        .verify(data, &ed25519_dalek::Signature::from_slice(sig).unwrap())
        .is_ok()
}

fn verify_p256(key: &KeyInfo, data: &[u8], signature_blob: &[u8]) -> bool {
    use p256::ecdsa::signature::Verifier;
    let mut cursor = TestCursor::new(&key.public_key);
    assert_eq!(cursor.string().unwrap(), b"ecdsa-sha2-nistp256");
    assert_eq!(cursor.string().unwrap(), b"nistp256");
    let point = cursor.string().unwrap();
    assert!(cursor.finish());
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(point).unwrap();
    let mut sig_cursor = TestCursor::new(signature_blob);
    assert_eq!(sig_cursor.string().unwrap(), b"ecdsa-sha2-nistp256");
    let inner = sig_cursor.string().unwrap();
    assert!(sig_cursor.finish());
    let mut fields = TestCursor::new(inner);
    let r = scalar_bytes(fields.string().unwrap());
    let s = scalar_bytes(fields.string().unwrap());
    assert!(fields.finish());
    let signature = P256Signature::from_scalars(
        p256::FieldBytes::from(r),
        p256::FieldBytes::from(s),
    )
    .unwrap();
    verifying.verify(data, &signature).is_ok()
}

fn scalar_bytes(raw: &[u8]) -> [u8; 32] {
    let trimmed = if raw.first() == Some(&0) { &raw[1..] } else { raw };
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    out
}

struct TestCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> TestCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let len = u32::from_be_bytes(self.bytes.get(self.pos..self.pos + 4)?.try_into().ok()?) as usize;
        self.pos += 4;
        let value = self.bytes.get(self.pos..self.pos + len)?;
        self.pos += len;
        Some(value)
    }

    fn finish(&self) -> bool {
        self.pos == self.bytes.len()
    }
}

#[test]
fn unit_t009_ssh_verification_and_login_parser() {
    let ed_host = HostKey::new_ed25519(7);
    let ec_host = HostKey::new_ecdsa(9);
    let session = b"session-identifier-with-arbitrary-length";
    for host in [&ed_host, &ec_host] {
        let blob = host.blob();
        let (algorithm, _) = protocol::parse_public_key_blob(&blob).unwrap();
        assert!(matches!(algorithm, KeyAlgorithm::Ed25519 | KeyAlgorithm::EcdsaP256));
        let signature = host.sign(session);
        assert!(protocol::verify_host_binding(&blob, session, &signature).unwrap());
        assert!(!protocol::verify_host_binding(&blob, b"other-session", &signature).unwrap());
        assert!(matches!(
            protocol::verify_host_binding(&blob, b"", &signature),
            Err(ProtocolError::Malformed)
        ));
    }
    let mut forged = ed_host.sign(session);
    let last = forged.len() - 1;
    forged[last] ^= 0x01;
    assert!(!protocol::verify_host_binding(&ed_host.blob(), session, &forged).unwrap());
    let mut rsa = Vec::new();
    ssh_string(&mut rsa, b"ssh-rsa");
    ssh_string(&mut rsa, &[1, 2, 3]);
    assert_eq!(
        protocol::parse_public_key_blob(&rsa).err(),
        Some(ProtocolError::UnsupportedAlgorithm)
    );

    let user_key = KeyInfo {
        id: KeyId([1; 16]),
        algorithm: KeyAlgorithm::Ed25519,
        public_key: {
            let key = Ed25519SigningKey::from_bytes(&[11; 32]);
            let mut blob = Vec::new();
            ssh_string(&mut blob, b"ssh-ed25519");
            ssh_string(&mut blob, key.verifying_key().as_bytes());
            blob
        },
        fingerprint: String::new(),
        alias: "alias".into(),
        comment: None,
        purpose: None,
        created: 0,
        expires: None,
    };
    let host_blob = ed_host.blob();
    for hostbound in [false, true] {
        let data = login_data(
            session,
            "demo-user",
            &user_key,
            hostbound.then_some(host_blob.as_slice()),
        );
        let parsed = protocol::parse_login_data(
            &data,
            Some(&host_blob),
            &user_key.public_key,
            SshSignatureAlgorithm::Ed25519,
        )
        .unwrap();
        assert_eq!(parsed.session_id, session);
        assert_eq!(parsed.public_key_blob, user_key.public_key.as_slice());
    }
    let standard = login_data(session, "demo-user", &user_key, None);

    let mut fields = TestCursor::new(&standard);
    fields.string().unwrap();
    let rest = &standard[fields.pos..];
    let mut wrong_session = Vec::new();
    ssh_string(&mut wrong_session, b"different-session");
    wrong_session.extend_from_slice(rest);
    let parsed = protocol::parse_login_data(
        &wrong_session,
        Some(&host_blob),
        &user_key.public_key,
        SshSignatureAlgorithm::Ed25519,
    )
    .unwrap();
    assert_eq!(parsed.session_id, b"different-session");

    let mut trailing = standard.clone();
    trailing.push(0);
    assert_eq!(
        protocol::parse_login_data(&trailing, Some(&host_blob), &user_key.public_key, SshSignatureAlgorithm::Ed25519).err(),
        Some(ProtocolError::Malformed)
    );
    let mutated = |index: usize, value: u8| {
        let mut copy = standard.clone();
        copy[index] = value;
        copy
    };
    let after_session = 4 + session.len();
    assert_eq!(
        protocol::parse_login_data(
            &mutated(after_session, 51),
            Some(&host_blob),
            &user_key.public_key,
            SshSignatureAlgorithm::Ed25519
        )
        .err(),
        Some(ProtocolError::Malformed)
    );
    // Trailing host key is unexpected for standard publickey.
    let mut standard_with_host = standard.clone();
    ssh_string(&mut standard_with_host, &host_blob);
    assert_eq!(
        protocol::parse_login_data(
            &standard_with_host,
            Some(&host_blob),
            &user_key.public_key,
            SshSignatureAlgorithm::Ed25519
        )
        .err(),
        Some(ProtocolError::Malformed)
    );
    let hostbound = login_data(session, "demo-user", &user_key, Some(&host_blob));
    let other_host = ec_host.blob();
    assert_eq!(
        protocol::parse_login_data(
            &hostbound,
            Some(&other_host),
            &user_key.public_key,
            SshSignatureAlgorithm::Ed25519
        )
        .err(),
        Some(ProtocolError::Mismatch)
    );
    // Inner/outer public key mismatch.
    let other_key = KeyInfo {
        public_key: ec_host.blob(),
        algorithm: KeyAlgorithm::EcdsaP256,
        ..user_key.clone()
    };
    let other_data = login_data(session, "demo-user", &other_key, None);
    assert_eq!(
        protocol::parse_login_data(
            &other_data,
            Some(&host_blob),
            &user_key.public_key,
            SshSignatureAlgorithm::Ed25519
        )
        .err(),
        Some(ProtocolError::Mismatch)
    );
    // Wrong algorithm name.
    let mut alg_cursor = TestCursor::new(&standard);
    let _session = alg_cursor.string().unwrap();
    assert_eq!(alg_cursor.bytes[alg_cursor.pos], 50);
    let mut wrong_alg = standard.clone();
    // Mutate the first byte of "ssh-ed25519" inside the algorithm string.
    let position = wrong_alg
        .windows(11)
        .position(|window| window == b"ssh-ed25519")
        .unwrap();
    wrong_alg[position] = b'X';
    assert!(
        protocol::parse_login_data(
            &wrong_alg,
            Some(&host_blob),
            &user_key.public_key,
            SshSignatureAlgorithm::Ed25519
        )
        .is_err()
    );
}

#[tokio::test]
async fn integration_t003_bearer_authentication() {
    let service = TestService::start(true).await;
    let key = service.add_key(KeyAlgorithm::Ed25519, Some("ops key"), None).await;
    let token = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key.id], None, &[])
        .await;
    let (status, headers, value) = service.get_keys(&token).await;
    assert_eq!(status, StatusCode::OK, "keys failed: {value}");
    assert_eq!(headers.get(header::CACHE_CONTROL).unwrap(), "no-store");
    let admin_token = service.admin_token().await;

    let host = HostKey::new_ed25519(21);
    let session = b"bearer-session";
    let sign = host.sign(session);
    let valid_bind = bind_body(&host, session, &sign, false);
    let data = login_data(session, "alice", &key, None);

    for path in ["/api/agent/v1/keys", "/api/agent/v1/bindings", "/api/agent/v1/sign"] {
        let method = if path.ends_with("keys") {
            reqwest::Method::GET
        } else {
            reqwest::Method::POST
        };
        let body = if path.ends_with("bindings") {
            Some(valid_bind.to_string())
        } else if path.ends_with("sign") {
            Some(json!({"binding_id": b64(&[1; 32]), "public_key_blob": b64(&key.public_key), "data": b64(&data), "flags": 0}).to_string())
        } else {
            None
        };
        let (status, headers, value) = service.request(method, path, &[], body).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(headers.get("www-authenticate").unwrap(), "Bearer");
        assert_eq!(value["error"]["code"], "AUTH_FAILED");
    }

    // Scheme is case-insensitive; token remains case-sensitive.
    let (status, _, _) = service
        .request(
            reqwest::Method::GET,
            "/api/agent/v1/keys",
            &[("authorization", &format!("bEaReR {token}"))],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, headers, value) = service
        .request(
            reqwest::Method::GET,
            "/api/agent/v1/keys",
            &[("authorization", &format!("Bearer {}", token.to_ascii_lowercase()))],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers.get("www-authenticate").unwrap(), "Bearer");
    assert_eq!(value["error"]["code"], "AUTH_FAILED");

    let invalid_headers: Vec<Vec<(&str, String)>> = vec![
        vec![("authorization", String::new())],
        vec![("authorization", "Bearer ".to_string())],
        vec![("authorization", "Bearer".to_string())],
        vec![("authorization", token.clone())],
        vec![("authorization", format!("Basic {token}"))],
        vec![("authorization", format!("Bearer Bearer {token}"))],
        vec![("authorization", format!("Bearer {token}, Bearer {token}"))],
        vec![("authorization", format!("Bearer  {token}"))],
        vec![("authorization", format!("Bearer {token}x"))],
        vec![("auth", format!("Bearer {token}"))],
        vec![("authorization", format!("Bearer {admin_token}"))],
    ];
    for headers in invalid_headers {
        let header_refs: Vec<(&str, &str)> = headers
            .iter()
            .map(|(name, value)| (*name, value.as_str()))
            .collect();
        let (status, response_headers, value) = service
            .request(reqwest::Method::GET, "/api/agent/v1/keys", &header_refs, None)
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "headers: {headers:?}");
        assert_eq!(response_headers.get("www-authenticate").unwrap(), "Bearer");
        assert_eq!(value["error"]["code"], "AUTH_FAILED");
    }
    // Duplicate Authorization headers.
    let (status, headers, value) = service
        .request(
            reqwest::Method::GET,
            "/api/agent/v1/keys",
            &[
                ("authorization", &format!("Bearer {token}")),
                ("authorization", &format!("Bearer {token}")),
            ],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(headers.get("www-authenticate").unwrap(), "Bearer");
    assert_eq!(value["error"]["code"], "AUTH_FAILED");

    // Client credentials cannot access admin endpoints and vice versa.
    let (status, _, _) = service
        .request(
            reqwest::Method::GET,
            "/api/admin/v1/keys",
            &[("authorization", &format!("Bearer {token}"))],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = service
        .get_keys(&admin_token)
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[test]
fn unit_t006_managed_rsa_flags_and_userauth() {
    let blob = |e: &[u8], n: &[u8]| {
        let mut bytes = Vec::new();
        ssh_string(&mut bytes, b"ssh-rsa");
        ssh_string(&mut bytes, e);
        ssh_string(&mut bytes, n);
        bytes
    };
    let e = [1, 0, 1];
    for width in [256, 384, 512] {
        let mut n = vec![0x81; width + 1];
        n[0] = 0;
        assert_eq!(protocol::parse_user_key_algorithm(&blob(&e, &n)), Ok(KeyAlgorithm::Rsa));
        for bad in [blob(&[0, 1, 0, 1], &n), blob(&e, &n[1..]), blob(&e, &n[..width])] {
            assert_eq!(protocol::parse_user_key_algorithm(&bad), Err(ProtocolError::Malformed));
        }
    }
    let mut public_key = Vec::new();
    ssh_string(&mut public_key, b"ssh-rsa");
    ssh_mpint(&mut public_key, &e);
    ssh_mpint(&mut public_key, &[0x83; 256]);
    let key = KeyInfo {
        id: KeyId([3; 16]), algorithm: KeyAlgorithm::Rsa, public_key,
        fingerprint: String::new(), alias: String::new(), comment: None,
        purpose: None, created: 0, expires: None,
    };
    for flags in [0, 1, 3, 5, 6, 8, u32::MAX] {
        assert_eq!(protocol::signature_algorithm(key.algorithm, flags), None);
    }
    for alg in [KeyAlgorithm::Ed25519, KeyAlgorithm::EcdsaP256] {
        assert_eq!(protocol::signature_algorithm(alg, 0).unwrap().key_algorithm(), alg);
        for flags in [2, 4, 6] {
            assert_eq!(protocol::signature_algorithm(alg, flags), None);
        }
    }
    assert_eq!(
        protocol::verify_host_binding(&key.public_key, b"session", b"signature"),
        Err(ProtocolError::UnsupportedAlgorithm)
    );
    for (flags, name) in [(2, "rsa-sha2-256"), (4, "rsa-sha2-512")] {
        let algorithm = protocol::signature_algorithm(key.algorithm, flags).unwrap();
        for field in ["ssh-rsa", "ssh-ed25519", "rsa-sha2-256", "rsa-sha2-512"] {
            let data = login_data_with_algorithm(b"session", "user", &key, None, field);
            assert_eq!(
                protocol::parse_login_data(&data, None, &key.public_key, algorithm).is_ok(),
                name == field
            );
        }
        let data = login_data_with_algorithm(b"session", "user", &key, Some(&key.public_key), name);
        for expected in [None, Some(key.public_key.as_slice())] {
            assert_eq!(
                protocol::parse_login_data(&data, expected, &key.public_key, algorithm).err(),
                Some(ProtocolError::UnsupportedAlgorithm)
            );
        }
    }
}
