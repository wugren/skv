use std::{
    io::Read,
    net::{Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{Method, StatusCode};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sfo_account::AccountErrorCode;
use sfo_http::{
    http_server::{HttpServer, Response as _},
    hyper_server::{HyperRequest, HyperResponse},
};
use skv_server::{
    HttpServerConfig, HyperHttpServer,
    account::{self, AdminAccountConfig, AdminLoginRateLimitConfig},
};

const BIN: &str = env!("CARGO_BIN_EXE_skv-server");
const USER: &str = "sample-admin";
const PASSWORD: &str = "synthetic-administrator-password";

struct Fixture {
    directory: tempfile::TempDir,
    encoded: String,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[62; 32]).to_pkcs8_der().unwrap();
        Self {
            directory,
            encoded: STANDARD.encode(key.as_bytes()),
        }
    }

    fn account_json(&self) -> Value {
        json!({"username": USER, "password": PASSWORD, "signing_key": self.encoded})
    }

    fn config(&self, port: u16) -> Value {
        json!({"account": self.account_json(), "login_rate_limit": {"window_seconds": 60, "max_attempts": 8}, "port": port})
    }

    fn write_config(&self, config: &Value) -> PathBuf {
        let path = self.directory.path().join("fixture.json");
        std::fs::write(&path, serde_json::to_vec(config).unwrap()).unwrap();
        path
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
}

fn login_digest(password: &str, timestamp: u64) -> String {
    let inner: [u8; 32] = Sha256::digest(password.as_bytes()).into();
    let mut hasher = Sha256::new();
    hasher.update(inner);
    hasher.update(timestamp.to_string().as_bytes());
    let outer: [u8; 32] = hasher.finalize().into();
    outer.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn login_body(timestamp: u64) -> Value {
    json!({
        "user_name": USER,
        "password": login_digest(PASSWORD, timestamp),
        "timestamp": timestamp,
        "login_nonce": URL_SAFE_NO_PAD.encode([21u8; 32]),
    })
}

async fn login(client: &reqwest::Client, address: SocketAddr) -> Value {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let reply = client
        .post(format!("http://{address}/account/login"))
        .json(&login_body(timestamp))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    let result: Value = reply.json().await.unwrap();
    assert_eq!(result["err"], 0);
    result["result"].clone()
}

fn refresh_request(client: &reqwest::Client, address: SocketAddr, token: &str) -> reqwest::RequestBuilder {
    client
        .post(format!("http://{address}/account/refresh_session"))
        .bearer_auth(token)
        .header("X-SKV-Refresh-Nonce", URL_SAFE_NO_PAD.encode([23u8; 32]))
}

#[tokio::test]
async fn t001_shared_server_registration() {
    let fixture = Fixture::new();
    let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let address = listener.local_addr().unwrap();
    let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", address.port()));
    let missing = serde_json::from_value(json!({"username": USER, "password": PASSWORD})).unwrap();
    let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 8).unwrap();
    assert!(matches!(
        account::register(&mut server, missing, limits),
        Err(account::AdminAuthError::InvalidConfig)
    ));
    let config: AdminAccountConfig = serde_json::from_value(fixture.account_json()).unwrap();
    let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 8).unwrap();
    let authenticator = account::register(&mut server, config, limits).unwrap();
    server.serve("/assembly-test", Method::GET, |_: HyperRequest| async {
        let mut response = HyperResponse::new(StatusCode::OK);
        response.set_body(b"same server".to_vec());
        Ok(response)
    });
    // Serve exactly one connection so both responses also prove reuse of that connection.
    let serve = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        Arc::new(server).serve_connection(stream).await.unwrap();
    });
    let client = client();
    let pair = login(&client, address).await;
    let token = pair["session"].as_str().unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        format!("Bearer {token}").parse().unwrap(),
    );
    assert_eq!(
        authenticator
            .authenticate(&headers)
            .await
            .unwrap()
            .subject(),
        "admin"
    );
    let other = client
        .get(format!("http://{address}/assembly-test"))
        .send()
        .await
        .unwrap();
    assert_eq!(other.status(), StatusCode::OK);
    assert_eq!(other.text().await.unwrap(), "same server");
    let renewal = pair["refresh_session"].as_str().unwrap();
    let refreshed = refresh_request(&client, address, renewal)
        .send()
        .await
        .unwrap();
    assert_eq!(refreshed.status(), StatusCode::OK);
    let refreshed: Value = refreshed.json().await.unwrap();
    assert_eq!(refreshed["err"], 0);
    assert_eq!(refreshed["result"]["refresh_session"], renewal);
    assert_ne!(refreshed["result"]["session"], pair["session"]);
    for (token, code) in [
        (token, 0u16),
        (renewal, AccountErrorCode::SessionInvalid.into()),
    ] {
        let info = client
            .get(format!("http://{address}/account/get_account_info"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        assert_eq!(info.status(), StatusCode::OK);
        let info: Value = info.json().await.unwrap();
        assert_eq!(info["err"], code);
        if code == 0 {
            assert_eq!(info["result"]["subject"], "admin");
        } else {
            assert!(info["result"].is_null());
        }
    }
    for (path, status) in [
        ("/unknown", StatusCode::NOT_FOUND),
        ("/account/login", StatusCode::METHOD_NOT_ALLOWED),
    ] {
        let reply = client
            .get(format!("http://{address}{path}"))
            .send()
            .await
            .unwrap();
        assert_eq!(reply.status(), status);
        assert_eq!(
            reply.headers()[http::header::ACCESS_CONTROL_MAX_AGE],
            "3600"
        );
        assert!(reply.bytes().await.unwrap().is_empty());
    }
    drop(client);
    tokio::time::timeout(Duration::from_secs(5), serve)
        .await
        .unwrap()
        .unwrap();
}

fn assert_version_command() {
    let output = run_to_exit(Command::new(BIN).arg("--version"));
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        concat!("skv-server ", env!("CARGO_PKG_VERSION"))
    );
    assert!(output.stderr.is_empty());
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run_to_exit(command: &mut Command) -> Output {
    let mut process = Running(
        command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let status = loop {
        if let Some(status) = process.0.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "skv-server should exit without listening"
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    process
        .0
        .stdout
        .take()
        .unwrap()
        .read_to_end(&mut stdout)
        .unwrap();
    process
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_end(&mut stderr)
        .unwrap();
    Output {
        status,
        stdout,
        stderr,
    }
}

async fn await_listener(address: SocketAddr, process: &mut Running) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            return;
        }
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited before startup"
        );
        assert!(
            Instant::now() < deadline,
            "server did not bind to the requested loopback address"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn assert_startup_error(config: &Path, expected: &str, fixture: &Fixture) {
    let output = run_to_exit(Command::new(BIN).arg("--config").arg(config));
    assert!(!output.status.success());
    let error = String::from_utf8(output.stderr).unwrap();
    // Only the fixed startup messages may precede the single redacted error.
    let mut lines = error.lines();
    let message = lines.next_back().expect("missing startup error");
    assert_eq!(
        message.split_once(" [ERROR] ").map(|(_, text)| text),
        Some(format!("skv-server: {expected}").as_str())
    );
    for line in lines {
        let (_, text) = line.split_once(" [INFO] skv-server: ").expect("unexpected diagnostic");
        assert!(text == concat!("Starting skv-server ", env!("CARGO_PKG_VERSION"))
            || text == "Server configuration loaded");
    }
    assert!(!error.contains(PASSWORD));
    assert!(!error.contains(&fixture.encoded));
    assert!(!error.contains(config.to_str().unwrap()));
}

fn yaml_config(port: u16) -> String {
    format!(
        "account:\n  username: '{USER}'\n  password: '{PASSWORD}'\n\
         login_rate_limit:\n  window_seconds: 60\n  max_attempts: 8\nport: {port}\n"
    )
}

#[test]
fn yaml_config_rejects_invalid_input_without_disclosure() {
    let fixture = Fixture::new();
    let path = fixture.directory.path().join("config.yaml");
    let valid = yaml_config(8080);
    for input in [
        format!("{valid}region: ['unterminated"),
        valid.replace("  max_attempts: 8\n", ""),
        format!("{valid}unsupported_setting: true\n"),
    ] {
        std::fs::write(&path, input).unwrap();
        assert_startup_error(&path, "invalid server configuration", &fixture);
    }
    let oversized = format!("{valid}#{}", "x".repeat(64 * 1024 - valid.len()));
    std::fs::write(&path, oversized).unwrap();
    assert_startup_error(&path, "server configuration exceeds 64 KiB", &fixture);
}

#[tokio::test]
async fn yaml_config_preserves_json_database() {
    let fixture = Fixture::new();
    let path = fixture.directory.path().join("legacy.json");
    for attempt in 1..=3 {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let config = match attempt {
            1 => fixture.config(address.port()).to_string(),
            2 => json!([
                fixture.account_json(),
                {"window_seconds": 60, "max_attempts": 8},
                address.port(), null, null, null, null
            ])
            .to_string(),
            _ => yaml_config(address.port()),
        };
        std::fs::write(&path, config).unwrap();
        drop(listener);
        let mut process = Running(
            Command::new(BIN)
                .current_dir(fixture.directory.path())
                .arg("--config")
                .arg(&path)
                .stdout(Stdio::null())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        await_listener(address, &mut process).await;
        let client = client();
        let pair = login(&client, address).await;
        let page: Value = client
            .get(format!("http://{address}/api/admin/v1/audit-events?limit=5&action=admin_login"))
            .bearer_auth(pair["session"].as_str().unwrap())
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(page["entries"].as_array().unwrap().len(), attempt);
        assert!(fixture.directory.path().join("users")
            .join(USER).join("service.sqlite3").is_file());
        assert!(!fixture.directory.path().join("legacy.json.sqlite3").exists());
    }
}

#[tokio::test]
async fn t004_binary_config_and_real_listener() {
    assert_version_command();
    let fixture = Fixture::new();
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = reservation.local_addr().unwrap();
    let original = fixture.config(address.port());

    // An occupied slot distinguishes pre-bind validation errors from a bind error.
    let mut legacy = original.clone();
    legacy["trusted_proxy_ips"] = json!(["127.0.0.1"]);
    assert_startup_error(
        &fixture.write_config(&legacy),
        "invalid server configuration",
        &fixture,
    );
    let mut invalid = original.clone();
    invalid["account"]
        .as_object_mut()
        .unwrap()
        .remove("password");
    assert_startup_error(
        &fixture.write_config(&invalid),
        "invalid server configuration",
        &fixture,
    );
    let mut invalid_limit = original.clone();
    invalid_limit["login_rate_limit"]["max_attempts"] = json!(0);
    assert_startup_error(
        &fixture.write_config(&invalid_limit),
        "invalid administrator login rate limit",
        &fixture,
    );
    let mut invalid_key = original.clone();
    invalid_key["account"]["signing_key"] = json!("not-base64");
    assert_startup_error(
        &fixture.write_config(&invalid_key),
        "could not initialize administrator authentication",
        &fixture,
    );
    let output = run_to_exit(&mut Command::new(BIN));
    assert!(!output.status.success());
    assert!(
        String::from_utf8(output.stderr)
            .unwrap()
            .contains("--config")
    );

    let config = fixture.write_config(&original);
    drop(reservation);
    let mut process = Running(
        Command::new(BIN)
            .arg("--config")
            .arg(config)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    await_listener(address, &mut process).await;
    let client = client();
    let pair = login(&client, address).await;
    let renewal = pair["refresh_session"].as_str().unwrap();
    let refresh = refresh_request(&client, address, renewal)
        .send()
        .await
        .unwrap();
    assert_eq!(refresh.status(), StatusCode::OK);
    let body: Value = refresh.json().await.unwrap();
    assert_eq!(body["result"]["refresh_session"], renewal);
    assert_ne!(body["result"]["session"], pair["session"]);

    process.0.kill().unwrap();
    process.0.wait().unwrap();
    let mut stderr = String::new();
    process
        .0
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    assert!(stderr.is_empty());
}

async fn start_signing_server(path: &Path, config: &str) -> (Running, SocketAddr) {
    let socket = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let text = config.replace("PORT", &addr.port().to_string());
    std::fs::write(path, &text).unwrap();
    drop(socket);
    let mut child = Running(Command::new(BIN)
        .arg("--config").arg(path)
        .stdout(Stdio::null()).stderr(Stdio::piped()).spawn().unwrap());
    await_listener(addr, &mut child).await;
    assert!(std::fs::read_to_string(path).unwrap() == text);
    (child, addr)
}

async fn check_pair(addr: SocketAddr, pair: &Value, accepted: bool) {
    let client = client();
    let session: Value = client
        .get(format!("http://{addr}/account/get_account_info"))
        .bearer_auth(pair["session"].as_str().unwrap())
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    assert_eq!(session["err"].as_u64().unwrap() == 0, accepted);
    let refresh: Value = refresh_request(
        &client,
        addr,
        pair["refresh_session"].as_str().unwrap(),
    )
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    assert_eq!(refresh["err"].as_u64().unwrap() == 0, accepted);
}

#[tokio::test]
async fn signing_key_default_restart() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let default = dir.join("admin-signing.der");
    let config = dir.join("config.yaml");
    let yaml = include_str!("../config.example.yaml")
        .replace("port: 8080", "port: PORT")
        .replace("'admin'", &format!("'{USER}'"))
        .replace("<替换为管理员密码>", PASSWORD);
    let (server, addr) = start_signing_server(&config, &yaml).await;
    let pair = login(&client(), addr).await;
    drop(server);
    let saved = std::fs::read(&default).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&default).unwrap().permissions().mode() & 0o077, 0);
    }
    let legacy = dir.join("old.der");
    std::fs::write(&legacy, b"invalid legacy file").unwrap();
    let mut json = fixture.config(8080);
    json["account"].as_object_mut().unwrap().remove("signing_key");
    json["account"]["signing_key_path"] = json!(legacy);
    let old_yaml = yaml.replace("account:", &format!("account:\n  signing_key_path: '{}'", legacy.display()));
    let old_json = json.to_string().replace("8080", "PORT");
    for (path, text) in [
        (config.clone(), yaml), (config, old_yaml), (dir.join("second.json"), old_json)
    ] {
        let (_server, address) = start_signing_server(&path, &text).await;
        check_pair(address, &pair, false).await;
        let current = login(&client(), address).await;
        check_pair(address, &current, true).await;
        assert!(std::fs::read(&default).unwrap() == saved);
        assert!(std::fs::read(&legacy).unwrap() == b"invalid legacy file");
    }
}

#[tokio::test]
async fn signing_key_inline_and_rotation() {
    let fixture = Fixture::new();
    let dir = fixture.directory.path();
    let default = dir.join("admin-signing.der");
    let legacy = dir.join("old.der");
    std::fs::write(&legacy, b"invalid legacy file").unwrap();
    // OpenSSL genpkey Ed25519 emits PKCS#8 v1 without an embedded public key.
    let mut der = vec![0x30, 0x2e, 2, 1, 0, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 4, 0x22, 4, 0x20];
    der.extend_from_slice(&[77; 32]);
    let encoded = STANDARD.encode(der);
    let yaml = yaml_config(8080).replace("8080", "PORT").replace("account:",
        &format!("account:\n  signing_key_path: '{}'\n  signing_key: '{encoded}'", legacy.display()));
    let (server, addr) = start_signing_server(&dir.join("config.yaml"), &yaml).await;
    let pair = login(&client(), addr).await;
    check_pair(addr, &pair, true).await;
    drop(server);
    assert!(!default.exists());
    std::fs::write(&default, b"broken default file").unwrap();
    let mut json = fixture.config(8080);
    json["account"]["signing_key_path"] = json!(legacy);
    for key in [encoded, fixture.encoded.clone()] {
        json["account"]["signing_key"] = json!(key);
        let (_server, addr) = start_signing_server(
            &dir.join("second.json"), &json.to_string().replace("8080", "PORT")
        ).await;
        check_pair(addr, &pair, false).await;
        let current = login(&client(), addr).await;
        check_pair(addr, &current, true).await;
        assert!(std::fs::read(&default).unwrap() == b"broken default file");
        assert!(std::fs::read(&legacy).unwrap() == b"invalid legacy file");
    }
    std::fs::write(&default, STANDARD.decode(&fixture.encoded).unwrap()).unwrap();
    json["account"]["signing_key"] = json!("invalid-synthetic-secret");
    assert_startup_error(&fixture.write_config(&json), "could not initialize administrator authentication", &fixture);
}

#[test]
fn signing_key_bad_default() {
    let fixture = Fixture::new();
    let mut config = fixture.config(8080);
    config["account"].as_object_mut().unwrap().remove("signing_key");
    let path = fixture.write_config(&config);
    let default = fixture.directory.path().join("admin-signing.der");
    let reject = || assert_startup_error(&path, "could not initialize administrator authentication", &fixture);
    std::fs::write(&default, b"invalid-private-key").unwrap();
    reject();
    assert!(std::fs::read(&default).unwrap() == b"invalid-private-key");
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        let _lock = std::fs::OpenOptions::new().read(true).share_mode(0).open(&default).unwrap();
        reject();
    }
    std::fs::remove_file(&default).unwrap();
    std::fs::create_dir(&default).unwrap();
    reject();
    assert!(default.is_dir());

    // The parent of the derived default cannot be created inside an ordinary file.
    let input: AdminAccountConfig = serde_json::from_value(config["account"].clone()).unwrap();
    let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", 8080));
    let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 8).unwrap();
    assert!(account::register(&mut server, input.with_config_path(&path.join("child")), limits).is_err());
    assert!(path.is_file());
}

