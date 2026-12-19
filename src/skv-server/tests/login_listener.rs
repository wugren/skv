use std::{
    net::Ipv4Addr,
    sync::{Arc, mpsc},
    time::Duration,
};

use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
use http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sfo_account::AccountErrorCode;
use skv_server::{
    HttpServerConfig, HyperHttpServer,
    account::{self, AdminLoginRateLimitConfig, LoginEvent, LoginEventListener, LoginOutcome},
};
use tokio::net::TcpListener;

struct Observer(mpsc::Sender<LoginEvent>);

#[async_trait::async_trait]
impl LoginEventListener for Observer {
    async fn on_login(&self, event: LoginEvent) {
        self.0.send(event).unwrap();
    }
}

#[tokio::test]
async fn t006_registration_and_login_event_contract() {
    const USER: &str = "demo-operator";
    const PASSWORD: &str = "synthetic-login-password";
    use base64::{Engine, engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD}};
    let key = SigningKey::from_bytes(&[83; 32]).to_pkcs8_der().unwrap();

    for observe in [false, true] {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", address.port()));
        let config = serde_json::from_value(json!({
            "username": USER, "password": PASSWORD, "signing_key": STANDARD.encode(key.as_bytes()),
        }))
        .unwrap();
        let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 4).unwrap();
        let (tx, rx) = mpsc::channel();
        let auth = if observe {
            account::register_with_login_listener(
                &mut server,
                config,
                limits,
                Arc::new(Observer(tx)),
            )
        } else {
            account::register(&mut server, config, limits)
        }
        .unwrap();
        let serve = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            Arc::new(server).serve_connection(stream).await.unwrap();
        });
        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        for (index, (password, expected)) in [
            (PASSWORD, LoginOutcome::Succeeded { subject: "admin" }),
            ("wrong", LoginOutcome::Failed),
        ].into_iter().enumerate() {
            let timestamp = now.saturating_sub(index as u64);
            let inner: [u8; 32] = Sha256::digest(password.as_bytes()).into();
            let mut hasher = Sha256::new();
            hasher.update(inner);
            hasher.update(timestamp.to_string().as_bytes());
            let outer: [u8; 32] = hasher.finalize().into();
            let digest: String = outer.iter().map(|byte| format!("{byte:02x}")).collect();
            let response = client
                .post(format!("http://{address}/account/login"))
                .json(&json!({
                    "user_name": USER,
                    "password": digest,
                    "timestamp": timestamp,
                    "login_nonce": URL_SAFE_NO_PAD.encode([29u8; 32]),
                }))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            let body: Value = response.json().await.unwrap();
            match expected {
                LoginOutcome::Succeeded { subject } => {
                    assert_eq!(body["err"], 0);
                    let session = body["result"]["session"].as_str().unwrap();
                    assert!(body["result"]["refresh_session"].is_string());
                    let mut headers = HeaderMap::new();
                    headers.insert(
                        header::AUTHORIZATION,
                        format!("Bearer {session}").parse().unwrap(),
                    );
                    assert_eq!(
                        auth.authenticate(&headers).await.unwrap().subject(),
                        subject
                    );
                }
                LoginOutcome::Failed => {
                    let code: u16 = AccountErrorCode::InvalidPassword.into();
                    assert_eq!(body["err"], code);
                    assert!(body["result"].is_null());
                }
            }
            if observe {
                // Exhaustive destructuring makes extra event fields a contract change.
                let LoginEvent { outcome, source_ip } = rx.try_recv().unwrap();
                assert_eq!(outcome, expected);
                assert_eq!(source_ip, Some(Ipv4Addr::LOCALHOST.into()));
                assert!(rx.try_recv().is_err());
            }
        }
        drop(client);
        tokio::time::timeout(Duration::from_secs(5), serve)
            .await
            .unwrap()
            .unwrap();
    }
}
