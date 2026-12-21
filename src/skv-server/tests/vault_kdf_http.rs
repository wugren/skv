use std::{
    net::{Ipv4Addr, SocketAddr},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use http::StatusCode;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use skv_server::account::b64url_encode;

#[path = "support/channel.rs"]
mod channel;

const BIN: &str = env!("CARGO_BIN_EXE_skv-server");
const USER: &str = "kdf-admin";
const PASSWORD: &str = "synthetic-kdf-administrator-password";

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(60))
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

async fn wait_listener(address: SocketAddr, process: &mut Running) {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if tokio::net::TcpStream::connect(address).await.is_ok() {
            return;
        }
        assert!(
            process.0.try_wait().unwrap().is_none(),
            "server exited before startup"
        );
        assert!(Instant::now() < deadline, "server did not bind");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn t004_default_dev_initialize_within_console_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let reservation = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = reservation.local_addr().unwrap();
    drop(reservation);
    let config = json!({
        "account": {"username": USER, "password": PASSWORD},
        "login_rate_limit": {"window_seconds": 60, "max_attempts": 10},
        "port": address.port(),
    });
    let config_path = dir.path().join("config.json");
    std::fs::write(&config_path, config.to_string()).unwrap();
    let mut process = Running(
        Command::new(BIN)
            .current_dir(dir.path())
            .arg("--config")
            .arg(&config_path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    wait_listener(address, &mut process).await;

    let client = client();
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut login_nonce = [0u8; 32];
    getrandom::getrandom(&mut login_nonce).unwrap();
    let reply = client
        .post(format!("http://{address}/account/login"))
        .json(&json!({
            "user_name": USER,
            "password": login_digest(PASSWORD, timestamp),
            "timestamp": timestamp,
            "login_nonce": b64url_encode(&login_nonce),
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), StatusCode::OK);
    let body: Value = reply.json().await.unwrap();
    assert_eq!(body["err"], 0);
    let pair = &body["result"];
    let mut channel = channel::Channel::connect(&format!("http://{address}"), pair)
        .await
        .unwrap();
    let started = Instant::now();
    let (status, result) = channel
        .request("vault.initialize", json!("New-vault-1passphrase"))
        .await;
    let elapsed = started.elapsed();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(result["state"], "unlocked");
    assert!(
        elapsed < Duration::from_secs(45),
        "default dev KDF initialize took {elapsed:?}, exceeding the 45s console timeout"
    );
    eprintln!("default dev KDF initialize elapsed: {elapsed:?}");
    assert!(
        !dir.path().join("data").join("vault.skv").exists(),
        "deferred initialize must not create the vault file"
    );
}
