use super::channel::Channel;
use super::*;
use crate::audit::AuditAction;

const VAULT_BASE: &str = "/api/admin/v1/vault";
const PASSWORD_VAULT: &str = "Synthetic-vault-1passphrase";

async fn vault_state(service: &Service, pair: &Value) -> String {
    let response = service
        .client
        .get(format!("{}{}/state", service.url, VAULT_BASE))
        .bearer_auth(access(pair))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()[http::header::CACHE_CONTROL], "no-store");
    response.json::<Value>().await.unwrap()["state"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn create_key(service: &Service, pair: &Value) -> Value {
    let response = service
        .client
        .post(format!("{}/api/admin/v1/keys", service.url))
        .bearer_auth(access(pair))
        .json(&json!({"algorithm": "ssh-ed25519", "comment": "vault unlock integration"}))
        .send()
        .await
        .unwrap();
    let status = response.status();
    let body: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    body
}

async fn audit_page(service: &Service) -> crate::audit::AuditPage {
    let audit = service.storage.audit.get().unwrap().clone();
    audit
        .query(AuditQuery {
            actor: None,
            action: None,
            before_seq: None,
            limit: 200,
        })
        .await
        .unwrap()
}

async fn audit_count(service: &Service, action: crate::audit::AuditAction) -> usize {
    audit_page(service)
        .await
        .entries
        .iter()
        .filter(|entry| entry.action == action)
        .count()
}

async fn init_vault(service: &Service, pair: &Value) {
    let mut channel = Channel::connect(&service.url, pair).await.unwrap();
    let (status, body) = channel
        .request("vault.initialize", json!(PASSWORD_VAULT))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "unlocked");
}

#[tokio::test]
async fn t004_passphrase_limits() {
    for passphrase in ["Aa1!密码abcd".to_string(), format!("Aa1!{}密码", "a".repeat(1014))] {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        let service = Service::start_private_vault_in(dir.clone(), 20, true).await;
        let pair = service.login(true).await;
        let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
        for invalid in [
            json!(""),
            json!(format!("Aa1!{}密码", "a".repeat(1015))),
            json!("Aa1!short"),
            json!("no-uppercase-123"),
            json!("NO-LOWERCASE-123"),
            json!("No-digits-here"),
            json!("No punctuation 123"),
            json!(null),
            json!({"passphrase": "invalid"}),
        ] {
            let (status, _) = channel.request("vault.initialize", invalid).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }
        assert_eq!(vault_state(&service, &pair).await, "uninitialized");
        assert_eq!(
            audit_count(&service, AuditAction::VaultUnlockFailed).await,
            0
        );
        let (status, body) = channel.request("vault.initialize", json!(passphrase)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["state"], "unlocked");
        assert_eq!(vault_state(&service, &pair).await, "unlocked");
        assert!(!dir.path().join("private").join("vault.skv").exists());
        assert_eq!(audit_count(&service, AuditAction::VaultUnlocked).await, 1);
        assert!(!body.to_string().contains(&passphrase));
    }
}

#[tokio::test]
async fn t004_authorization() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    for token in [json!("invalid"), pair["refresh_session"].clone()] {
        let mut invalid = pair.clone();
        invalid["session"] = token;
        assert!(matches!(
            Channel::connect(&service.url, &invalid).await,
            Err(StatusCode::UNAUTHORIZED)
        ));
    }
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, _) = channel.request("vault.unknown", json!("invalid")).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(vault_state(&service, &pair).await, "uninitialized");
    assert_eq!(audit_count(&service, AuditAction::VaultUnlocked).await, 0);
    assert_eq!(
        audit_count(&service, AuditAction::VaultUnlockFailed).await,
        0
    );

    let refreshed: Value = service
        .client
        .post(format!("{}/account/refresh_session", service.url))
        .bearer_auth(pair["refresh_session"].as_str().unwrap())
        .header("X-SKV-Refresh-Nonce", b64url(&[3; 32]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refreshed["err"], 0);
    let mut renewed = pair.clone();
    renewed["session"] = refreshed["result"]["session"].clone();
    assert_ne!(access(&pair), access(&renewed));
    drop(channel);
    init_vault(&service, &renewed).await;
    assert_eq!(vault_state(&service, &renewed).await, "unlocked");
}

#[tokio::test]
async fn t004_locked_unlock_wrong_and_corrupt() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let service = Service::start_private_vault_in(dir.clone(), 20, true).await;
    let pair = service.login(true).await;
    init_vault(&service, &pair).await;
    create_key(&service, &pair).await;
    let vault_path = dir.path().join("private").join("vault.skv");
    assert!(vault_path.is_file());
    service.stop().await;

    let service = Service::start_private_vault_in(dir.clone(), 20, true).await;
    let pair = service.login(true).await;
    assert_eq!(vault_state(&service, &pair).await, "locked");
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, body) = channel
        .request("vault.unlock", json!("wrong-passphrase"))
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(vault_state(&service, &pair).await, "locked");
    assert_eq!(
        audit_count(&service, AuditAction::VaultUnlockFailed).await,
        1
    );

    let (status, body) = channel.request("vault.unlock", json!(PASSWORD_VAULT)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "unlocked");
    assert_eq!(audit_count(&service, AuditAction::VaultUnlocked).await, 2);
    let keys: Value = service
        .client
        .get(format!("{}/api/admin/v1/keys", service.url))
        .bearer_auth(access(&pair))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(keys["keys"].as_array().unwrap().len(), 1);
    let audit = format!("{:?}", audit_page(&service).await);

    assert!(!audit.contains(PASSWORD_VAULT));
    assert!(!audit.contains("wrong-passphrase"));
    assert!(!body.to_string().contains(PASSWORD_VAULT));
    drop(channel);
    service.stop().await;

    std::fs::write(vault_path, b"corrupted vault bytes").unwrap();
    let service = Service::start_private_vault_in(dir, 20, true).await;
    let pair = service.login(true).await;
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, body) = channel.request("vault.unlock", json!(PASSWORD_VAULT)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(vault_state(&service, &pair).await, "locked");
    assert_eq!(
        audit_count(&service, AuditAction::VaultUnlockFailed).await,
        2
    );
}

#[tokio::test]
async fn t004_failure_throttle_and_audit_failure() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let service = Service::start_private_vault_in(dir.clone(), 20, true).await;
    let pair = service.login(true).await;
    init_vault(&service, &pair).await;
    create_key(&service, &pair).await;
    service.stop().await;

    let service = Service::start_private_vault_in(dir, 20, true).await;
    let pair = service.login(true).await;
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    for attempt in 0..5 {
        let (status, body) = channel
            .request("vault.unlock", json!("wrong-passphrase"))
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "attempt {attempt}: {body}");
    }
    // Reconnecting cannot bypass the Vault's failure counter.
    drop(channel);
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, body) = channel.request("vault.unlock", json!(PASSWORD_VAULT)).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
    assert_eq!(vault_state(&service, &pair).await, "locked");
    assert_eq!(
        audit_count(&service, AuditAction::VaultUnlockFailed).await,
        6
    );

    let no_audit = Service::start(20, false).await;
    let pair = no_audit.login(true).await;
    let mut channel = Channel::connect(&no_audit.url, &pair).await.unwrap();
    let (status, body) = channel
        .request("vault.initialize", json!(PASSWORD_VAULT))
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    assert_eq!(body["operation_completed"], true);
    assert_eq!(body["state"], "unlocked");
    assert_eq!(vault_state(&no_audit, &pair).await, "unlocked");
    assert!(!no_audit.dir.path().join("vault.skv").exists());
    assert!(!body.to_string().contains(PASSWORD_VAULT));
}

#[tokio::test]
async fn t004_operation_binding_and_concurrent_initialize() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let service = Service::start_private_vault_in(dir.clone(), 20, true).await;
    let pair = service.login(true).await;
    let mut a = Channel::connect(&service.url, &pair).await.unwrap();
    let mut b = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, body) = a.request("vault.unlock", json!("premature")).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["state"], "uninitialized");

    let (result_a, result_b) = tokio::join!(
        a.request("vault.initialize", json!("Passphrase-1a")),
        b.request("vault.initialize", json!("Passphrase-1b")),
    );
    let (winner, loser) = match (result_a.0, result_b.0) {
        (StatusCode::OK, StatusCode::CONFLICT) => ("Passphrase-1a", "Passphrase-1b"),
        (StatusCode::CONFLICT, StatusCode::OK) => ("Passphrase-1b", "Passphrase-1a"),
        statuses => panic!("expected one winner and one conflict, got {statuses:?}"),
    };
    assert_eq!(result_a.1["state"], "unlocked");
    assert_eq!(result_b.1["state"], "unlocked");
    assert_eq!(audit_count(&service, AuditAction::VaultUnlocked).await, 1);
    assert_eq!(
        audit_count(&service, AuditAction::VaultUnlockFailed).await,
        0
    );
    create_key(&service, &pair).await;
    drop((a, b));
    service.stop().await;

    let service = Service::start_private_vault_in(dir, 20, true).await;
    let pair = service.login(true).await;
    assert_eq!(vault_state(&service, &pair).await, "locked");
    let mut a = Channel::connect(&service.url, &pair).await.unwrap();
    let mut b = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, body) = a.request("vault.initialize", json!(loser)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["state"], "locked");
    let (status, _) = a.request("vault.unlock", json!(loser)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(vault_state(&service, &pair).await, "locked");
    let (status, _) = a.request("vault.unlock", json!(winner)).await;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = b.request("vault.unlock", json!(winner)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["state"], "unlocked");
    assert_eq!(vault_state(&service, &pair).await, "unlocked");
    assert_eq!(audit_count(&service, AuditAction::VaultUnlocked).await, 2);
    assert_eq!(
        audit_count(&service, AuditAction::VaultUnlockFailed).await,
        1
    );
}

#[tokio::test]
async fn t005_retired_routes() {
    let service = Service::start(20, true).await;
    let pair = service.login(true).await;
    assert_eq!(vault_state(&service, &pair).await, "uninitialized");
    let challenge = json!({
        "version": "skv-unlock-v1", "purpose": "initialize", "expected_state": "uninitialized",
        "challenge_nonce": b64url(&[9; 32]),
    });
    let envelope = json!({
        "version": "skv-unlock-v1", "purpose": "initialize", "expected_state": "uninitialized",
        "challenge_id": b64url(&[7; 32]), "client_public_key": pair["proof_public_key"],
        "iv": b64url(&[5; 12]), "ciphertext": b64url(&[1; 32]),
    });
    for (route, body) in [("unlock/challenges", challenge), ("unlock", envelope)] {
        let response = service
            .client
            .post(format!("{}{VAULT_BASE}/{route}", service.url))
            .bearer_auth(access(&pair))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let reply = response.text().await.unwrap();
        assert!(!reply.contains("challenge_id") && !reply.contains("challenge_signature"));
        assert_eq!(vault_state(&service, &pair).await, "uninitialized");
        assert_eq!(audit_count(&service, AuditAction::VaultUnlocked).await, 0);
        assert_eq!(
            audit_count(&service, AuditAction::VaultUnlockFailed).await,
            0
        );
    }
    init_vault(&service, &pair).await;
    assert_eq!(vault_state(&service, &pair).await, "unlocked");
}
