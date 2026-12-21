use std::{
    fs,
    path::Path,
    sync::Arc,
    time::{Duration, SystemTime},
};

use base64::{Engine, engine::general_purpose::STANDARD};
use http::StatusCode;
use serde_json::{Value, json};

use super::channel::Channel;
use super::*;
use crate::{
    audit::{AuditAction, AuditObject, AuditQuery},
    key_management::{
        ExportSelection, KeyAlgorithm, KeyError, KeyInfo, NewKeyMetadata, SshSignatureAlgorithm,
    },
};

const PACKAGE_PASSPHRASE: &str = "Synthetic package 1-passphrase";
static VAULT_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn vault_files(path: &Path) -> [(SystemTime, Vec<u8>); 2] {
    let guard = path.with_file_name("vault.guard");
    [path, guard.as_path()].map(|file| {
        let modified = fs::metadata(file).unwrap().modified().unwrap();
        (modified, fs::read(file).unwrap())
    })
}

fn seed_key(service: &Service, alias: &str) -> KeyInfo {
    service
        .keys()
        .lock()
        .unwrap()
        .create_key(
            KeyAlgorithm::Ed25519,
            NewKeyMetadata {
                alias: alias.into(),
                comment: Some(alias.into()),
            },
        )
        .unwrap()
}

// Produce a compatible SKVX independently of the network handler, with a
// different valid KDF cost so the importer must honor the file's own header.
fn existing_package(service: &Service, passphrase: &str) -> Vec<u8> {
    service
        .keys()
        .lock()
        .unwrap()
        .export_keys_with_kdf(
            ExportSelection::All,
            LocalSecret::new(passphrase.as_bytes().to_vec()),
            KdfParams::from_memory_kib(1024).unwrap(),
        )
        .unwrap()
}

async fn backup(service: &Service, pair: &Value, passphrase: &str) -> (StatusCode, Value, Vec<u8>) {
    let mut channel = Channel::connect(&service.url, pair).await.unwrap();
    let meta = json!({
        "passphrase": std::str::from_utf8(VAULT_PASSPHRASE).unwrap(),
        "backup_passphrase": passphrase,
    }).to_string();
    let (status, body, package) = channel.transfer("vault.backup.v2", &meta, &[]).await;
    if status == StatusCode::OK {
        assert!(body.is_null());
        assert!(package.starts_with(b"SKVX"));
    } else {
        assert!(package.is_empty());
    }
    (status, body, package)
}

async fn restore(
    service: &Service,
    pair: &Value,
    passphrase: &str,
    package: &[u8],
) -> (StatusCode, Value) {
    let mut channel = Channel::connect(&service.url, pair).await.unwrap();
    let (status, body, file) = channel.transfer("vault.restore", passphrase, package).await;
    assert!(file.is_empty());
    (status, body)
}

async fn audit_count(service: &Service, action: AuditAction) -> usize {
    let page = service
        .storage
        .audit
        .get()
        .unwrap()
        .query(AuditQuery {
            actor: None,
            action: Some(action),
            before_seq: None,
            limit: 200,
        })
        .await
        .unwrap();
    for entry in &page.entries {
        assert_eq!(entry.action, action);
        assert_eq!(entry.object, Some(AuditObject::Vault));
    }
    let text = format!("{page:?}");
    assert!(!text.contains(PACKAGE_PASSPHRASE));
    assert!(!text.contains("PRIVATE"));
    assert!(!text.contains("sealed"));
    page.entries.len()
}

#[tokio::test]
async fn t052_backup_t001_backup_restore_round_trip_and_audit() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let pair = source.login(true).await;
    let seeded: Vec<_> = (0..17)
        .map(|i| {
            source
                .keys()
                .lock()
                .unwrap()
                .create_key(
                    KeyAlgorithm::Ed25519,
                    NewKeyMetadata {
                        alias: format!("backup-source-{i}"),
                        comment: Some("x".repeat(4096)),
                    },
                )
                .unwrap()
        })
        .collect();
    // The offer fits, but a restore would need space for the package too.
    {
        let mut channel = Channel::connect(&source.url, &pair).await.unwrap();
        let padding = 48 * 1024 * 1024 - 1024;
        let mut meta = format!(
            r#"{{"passphrase":"{}","backup_passphrase":"{PACKAGE_PASSPHRASE}"#,
            std::str::from_utf8(VAULT_PASSPHRASE).unwrap(),
        );
        meta.reserve(padding + 2);
        meta.extend(std::iter::repeat_n('x', padding));
        meta.push_str("\"}");
        assert_eq!(channel.offer("vault.backup.v2", meta.len(), 0).await, StatusCode::CONTINUE);
        for offset in (0..meta.len()).step_by(Channel::CHUNK) {
            channel.chunk(meta.as_bytes(), offset).await;
        }
        drop(meta);
        let (status, _, bytes) = channel.result().await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(bytes.is_empty());
        assert_eq!(audit_count(&source, AuditAction::VaultBackup).await, 0);
    }
    let password = format!("{PACKAGE_PASSPHRASE}{}", "密".repeat(23_000));
    let (status, _, package) = backup(&source, &pair, &password).await;
    assert_eq!(status, StatusCode::OK);
    assert!(package.len() > 65536);
    assert_eq!(audit_count(&source, AuditAction::VaultBackup).await, 1);

    let target = Service::start_with_keys(20, true).await;
    let pair = target.login(true).await;
    let mut expected = vec![seed_key(&target, "existing")];
    let (status, body) = restore(&target, &pair, &password, &package).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["restored"], seeded.len());
    let ids: Vec<_> = seeded.iter().map(|key| key.id.to_hex()).collect();
    assert_eq!(body["key_ids"], json!(ids));
    expected.extend(seeded);
    assert_eq!(target.keys().lock().unwrap().list_keys().unwrap(), expected);
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 1);
}

#[tokio::test]
async fn t052_backup_compatible_package_and_state_boundaries() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let key = seed_key(&source, "legacy-package");
    let legacy = "old";
    let package = existing_package(&source, legacy);
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let target = Service::start_with_keys_in(dir.clone(), 20, true).await;
    let pair = target.login(true).await;
    let kept = seed_key(&target, "kept");
    let (status, body) = restore(&target, &pair, legacy, &package).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["restored"], 1);
    assert_eq!(body["key_ids"], json!([key.id.to_hex()]));
    assert_eq!(
        target.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept, key]
    );

    assert_eq!(backup(&target, &pair, "").await.0, StatusCode::BAD_REQUEST);
    let mut client = Channel::connect(&target.url, &pair).await.unwrap();
    assert_eq!(
        client.offer("vault.backup.v2", 48 * 1024 * 1024 + 1, 0).await,
        StatusCode::PAYLOAD_TOO_LARGE
    );
    assert_eq!(
        client.offer("vault.backup.v2", 1, 1).await,
        StatusCode::BAD_REQUEST
    );
    drop(client);
    assert_eq!(audit_count(&target, AuditAction::VaultBackup).await, 0);
    target.stop().await;

    let path = test_vault_path(dir.path());
    let persisted = vault_files(&path);
    let locked = Service::start_with_vault(dir, 20, true, false, true, path.clone()).await;
    let fresh = Service::start(20, true).await;
    for (service, state) in [(&locked, "locked"), (&fresh, "uninitialized")] {
        let pair = service.login(true).await;
        let (status, body, _) = backup(service, &pair, PACKAGE_PASSPHRASE).await;
        assert_eq!(status, StatusCode::LOCKED);
        assert_eq!(body["state"], state);
        let (status, body) = restore(service, &pair, PACKAGE_PASSPHRASE, &package).await;
        assert_eq!(status, StatusCode::LOCKED);
        assert_eq!(body["state"], state);
        assert_eq!(audit_count(service, AuditAction::VaultBackup).await, 0);
        assert_eq!(
            audit_count(service, AuditAction::VaultRestore).await,
            usize::from(state == "locked")
        );
    }
    assert!(vault_files(&path) == persisted);
    assert!(!test_vault_path(fresh.dir.path()).exists());
}

#[tokio::test]
async fn t052_restore_t002_invalid_packages_and_conflicts_preserve_store() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let source_pair = source.login(true).await;
    let first = seed_key(&source, "restored");
    let (status, _, package) = backup(&source, &source_pair, PACKAGE_PASSPHRASE).await;
    assert_eq!(status, StatusCode::OK);

    let target = Service::start_with_keys(20, true).await;
    let pair = target.login(true).await;
    let kept = seed_key(&target, "kept");
    let before = target.keys().lock().unwrap().list_keys().unwrap();
    let path = test_vault_path(target.dir.path());
    let persisted = vault_files(&path);

    let (status, _) = restore(&target, &pair, "", &package).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(vault_files(&path) == persisted);
    let (status, body) = restore(&target, &pair, "wrong passphrase", &package).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(vault_files(&path) == persisted);

    let mut corrupt = package.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &corrupt).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(vault_files(&path) == persisted);

    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, b"plaintext").await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(vault_files(&path) == persisted);

    assert_eq!(target.keys().lock().unwrap().list_keys().unwrap(), before);
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 0);

    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &package).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let second = seed_key(&source, "missing");
    let mixed = existing_package(&source, PACKAGE_PASSPHRASE);
    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &mixed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"restored": 1, "key_ids": [second.id.to_hex()]}));
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 2);
    let dir = target.dir.clone();
    target.stop().await;

    let target = Service::start_with_keys_in(dir, 20, true).await;
    let pair = target.login(true).await;
    let expected = vec![kept, first, second];
    assert_eq!(target.keys().lock().unwrap().list_keys().unwrap(), expected);
    let before = vault_files(&path);
    let audits = audit_count(&target, AuditAction::VaultRestore).await;
    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &mixed).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body, json!({"restored": 0, "key_ids": []}));
    assert!(vault_files(&path) == before);
    assert_eq!(target.keys().lock().unwrap().list_keys().unwrap(), expected);
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, audits + 1);

    let alias_source = Service::start_with_keys(20, true).await;
    let alias_source_pair = alias_source.login(true).await;
    seed_key(&alias_source, "would-be-added");
    seed_key(&alias_source, "shared-alias");
    let (status, _, alias_package) =
        backup(&alias_source, &alias_source_pair, PACKAGE_PASSPHRASE).await;
    assert_eq!(status, StatusCode::OK);

    let alias_target = Service::start_with_keys(20, true).await;
    let alias_target_pair = alias_target.login(true).await;
    let alias_kept = seed_key(&alias_target, "shared-alias");
    let alias_before = alias_target.keys().lock().unwrap().list_keys().unwrap();
    let (status, body) = restore(
        &alias_target,
        &alias_target_pair,
        PACKAGE_PASSPHRASE,
        &alias_package,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(
        alias_target.keys().lock().unwrap().list_keys().unwrap(),
        alias_before
    );
    assert!(alias_before.iter().any(|key| key.id == alias_kept.id));

    assert_eq!(
        audit_count(&alias_target, AuditAction::VaultRestore).await,
        0
    );
}

#[tokio::test]
async fn t052_restore_t003_append_persistence_concurrency_and_write_failure() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let source_pair = source.login(true).await;
    seed_key(&source, "restored");
    let (status, _, package) = backup(&source, &source_pair, PACKAGE_PASSPHRASE).await;
    assert_eq!(status, StatusCode::OK);

    let directory = Arc::new(tempfile::tempdir().unwrap());
    let target = Service::start_with_keys_in(directory.clone(), 20, true).await;
    let pair = target.login(true).await;
    let kept = seed_key(&target, "kept");
    let store = target.keys();

    let signers: Vec<_> = (0..16u8)
        .map(|value| {
            let store = store.clone();
            let id = kept.id;
            tokio::task::spawn_blocking(move || -> Result<(), KeyError> {
                store
                    .lock()
                    .unwrap()
                    .sign_at(id, SshSignatureAlgorithm::Ed25519, &[value], now_secs())
                    .map(|_| ())
            })
        })
        .collect();

    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &package).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    for signer in signers {
        signer.await.unwrap().unwrap();
    }
    assert_eq!(store.lock().unwrap().list_keys().unwrap().len(), 2);

    let third = Service::start_with_keys(20, true).await;
    let third_pair = third.login(true).await;
    let third_key = seed_key(&third, "third");
    let (status, _, third_package) = backup(&third, &third_pair, PACKAGE_PASSPHRASE).await;
    assert_eq!(status, StatusCode::OK);

    let intent = test_vault_path(directory.path()).with_file_name("vault.txn");
    fs::write(&intent, b"x").unwrap();
    let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &third_package).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
    fs::remove_file(intent).unwrap();

    drop(store);
    target.stop().await;

    let restarted = Service::start_with_keys_in(directory.clone(), 20, true).await;
    let restarted_pair = restarted.login(true).await;
    assert!(restarted_pair["session"].is_string());
    let keys = restarted.keys().lock().unwrap().list_keys().unwrap();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().any(|key| key.id == kept.id));
    assert!(
        !keys
            .iter()
            .any(|key| key.fingerprint == third_key.fingerprint)
    );
}

#[tokio::test]
async fn t052_restore_t003_audit_failure() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let source_pair = source.login(true).await;
    let restored = seed_key(&source, "audit-restored");
    let (status, _, package) = backup(&source, &source_pair, PACKAGE_PASSPHRASE).await;
    assert_eq!(status, StatusCode::OK);

    for ready in [false, true] {
        let target = Service::start_with_keys(20, ready).await;
        let pair = target.login(true).await;
        let kept = seed_key(&target, "audit-kept");
        if ready {
            sqlx::query(
                "CREATE TRIGGER fail_vault_audit BEFORE INSERT ON skv_audit_events
                 BEGIN SELECT RAISE(ABORT, 'synthetic audit failure'); END",
            )
            .execute(&target.storage.pool)
            .await
            .unwrap();
        }
        let (status, error, bytes) = backup(&target, &pair, PACKAGE_PASSPHRASE).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(bytes.is_empty());
        assert!(error.get("error").is_some());
        assert!(error.get("restored").is_none());

        let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &package).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["operation_completed"], true);
        assert_eq!(body["restored"], 1);
        assert_eq!(body["key_ids"], json!([restored.id.to_hex()]));
        let (status, body) = restore(&target, &pair, PACKAGE_PASSPHRASE, &package).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(body["operation_completed"], true);
        assert_eq!(body["restored"], 0);
        assert_eq!(body["key_ids"], json!([]));
        let keys = target.keys().lock().unwrap().list_keys().unwrap();
        assert_eq!(keys, vec![kept, restored.clone()]);
        if ready {
            assert_eq!(audit_count(&target, AuditAction::VaultBackup).await, 0);
            assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 0);
        }
    }
}

#[tokio::test]
async fn t052_backup_t004_access_boundary() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    use crate::client_credentials::{self, CredentialPolicy, Environment, Expiry, IssueRequest};

    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let manager = service.storage.credentials().await.unwrap();
    let issued = manager
        .issue(IssueRequest {
            client_id: client_credentials::ClientId([12; 16]),
            environment: Environment::Production,
            label: "demo client".into(),
            issued_by: "demo-admin".into(),
            expiry: Expiry::Default,
            policy: CredentialPolicy::default(),
        })
        .await
        .unwrap();
    for token in [
        "invalid".to_owned(),
        session_until(901),
        pair["refresh_session"].as_str().unwrap().to_owned(),
        issued.expose_token().to_owned(),
    ] {
        let mut invalid = pair.clone();
        invalid["session"] = json!(token);
        assert!(matches!(
            Channel::connect(&service.url, &invalid).await,
            Err(StatusCode::UNAUTHORIZED)
        ));
    }
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    for op in ["vault.backup.v2", "vault.restore"] {
        assert_eq!(
            channel.request(op, Value::Null).await.0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(audit_count(&service, AuditAction::VaultBackup).await, 0);
    assert_eq!(audit_count(&service, AuditAction::VaultRestore).await, 0);
}

#[tokio::test]
async fn t052_restore_concurrent_and_disconnected() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let first = seed_key(&source, "concurrent");
    let package = existing_package(&source, PACKAGE_PASSPHRASE);
    let target = Service::start_with_keys(20, true).await;
    let pair = target.login(true).await;
    let kept = seed_key(&target, "kept");

    let mut a = Channel::connect(&target.url, &pair).await.unwrap();
    let mut b = Channel::connect(&target.url, &pair).await.unwrap();
    for channel in [&mut a, &mut b] {
        assert_eq!(
            channel
                .offer("vault.restore", PACKAGE_PASSPHRASE.len(), package.len())
                .await,
            StatusCode::CONTINUE
        );
    }
    let upload = [PACKAGE_PASSPHRASE.as_bytes(), &package].concat();
    assert!(upload.len() < Channel::CHUNK);
    tokio::join!(a.chunk(&upload, 0), b.chunk(&upload, 0));
    let (left, right) = tokio::join!(a.result(), b.result());
    assert_eq!((left.0, right.0), (StatusCode::OK, StatusCode::OK));
    let mut results = [left.1, right.1];
    results.sort_by_key(|body| body["restored"].as_u64().unwrap());
    assert_eq!(results[0], json!({"restored": 0, "key_ids": []}));
    assert_eq!(results[1], json!({"restored": 1, "key_ids": [first.id.to_hex()]}));
    assert_eq!(
        target.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept, first]
    );
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 2);

    // Hold the audit write so the client can disconnect strictly between
    // commit and reply. Releasing the lock must let the single audit finish.
    let second_source = Service::start_with_keys(20, true).await;
    let second = seed_key(&second_source, "disconnect");
    let package = existing_package(&second_source, PACKAGE_PASSPHRASE);
    assert_eq!(
        a.offer("vault.restore", PACKAGE_PASSPHRASE.len(), package.len())
            .await,
        StatusCode::CONTINUE
    );
    let upload = [PACKAGE_PASSPHRASE.as_bytes(), &package].concat();
    assert!(upload.len() < Channel::CHUNK);
    let tx = target
        .storage
        .pool
        .begin_with("BEGIN IMMEDIATE")
        .await
        .unwrap();
    a.chunk(&upload, 0).await;
    let store = target.keys();
    timeout(WAIT, async {
        loop {
            if store
                .try_lock()
                .is_ok_and(|store| store.get_key(second.id).is_ok())
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("restore did not commit");
    drop(a);
    tx.rollback().await.unwrap();
    timeout(WAIT, async {
        while audit_count(&target, AuditAction::VaultRestore).await < 3 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("audit did not finish");
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 3);
    assert_eq!(store.lock().unwrap().list_keys().unwrap().len(), 3);
}

fn session_until(exp: u64) -> String {
    encode(
        &Header::new(Algorithm::EdDSA),
        &json!({"sub":"skv-server-admin","iat":exp - 900,"exp":exp,
                "data":{"subject":"admin","nonce":"demo"}}),
        &EncodingKey::from_ed_der(&der()),
    )
    .unwrap()
}

#[tokio::test]
async fn t052_restore_interrupted_and_expired_uploads() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    let restored = seed_key(&source, "interrupted");
    let password = "p".repeat(Channel::CHUNK);
    let package = existing_package(&source, &password);
    let upload = [password.as_bytes(), &package].concat();
    assert!(package.len() < Channel::CHUNK);
    let target = Service::start_with_keys(20, true).await;
    let pair = target.login(true).await;
    let kept = seed_key(&target, "kept");
    let path = test_vault_path(target.dir.path());
    let before = fs::read(&path).unwrap();
    let mut stalled = Channel::connect(&target.url, &pair).await.unwrap();
    assert_eq!(
        stalled
            .offer("vault.restore", password.len(), package.len())
            .await,
        StatusCode::CONTINUE
    );
    stalled.chunk(&upload, 0).await;

    let mut temporary = pair.clone();
    let exp = now_secs() + 4;
    temporary["session"] = json!(session_until(exp));
    let mut expiring = Channel::connect(&target.url, &temporary).await.unwrap();
    assert_eq!(
        expiring
            .offer("vault.restore", password.len(), package.len())
            .await,
        StatusCode::CONTINUE
    );
    expiring.chunk(&upload, 0).await;
    timeout(WAIT, async {
        while now_secs() < exp {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    expiring.chunk(&upload, Channel::CHUNK).await;
    assert_eq!(expiring.result().await.0, StatusCode::UNAUTHORIZED);
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 0);
    assert!(fs::read(&path).unwrap() == before);
    assert_eq!(
        target.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept.clone()]
    );

    // The stalled transfer cannot own the restore writer. Another complete
    // upload succeeds before the stalled client disconnects.
    let (status, _) = timeout(WAIT, restore(&target, &pair, &password, &package))
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK);
    drop(stalled);
    assert_eq!(
        target.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept, restored]
    );
    assert_eq!(audit_count(&target, AuditAction::VaultRestore).await, 1);
}

#[tokio::test]
async fn retired_vault_http_routes() {
    let _serial = VAULT_TEST_LOCK.lock().await;
    let source = Service::start_with_keys(20, true).await;
    seed_key(&source, "legacy-source");
    let package = existing_package(&source, PACKAGE_PASSPHRASE);
    let service = Service::start_with_keys(20, true).await;
    let kept = seed_key(&service, "legacy-target");
    let pair = service.login(true).await;
    let backup = json!({"passphrase": PACKAGE_PASSPHRASE});
    let restore = json!({"passphrase": PACKAGE_PASSPHRASE, "package": STANDARD.encode(package)});
    for (route, body) in [
        ("/api/admin/v1/vault/backups", backup),
        ("/api/admin/v1/vault/restores", restore),
    ] {
        let response = service
            .client
            .post(format!("{}{route}", service.url))
            .bearer_auth(access(&pair))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        let bytes = response.bytes().await.unwrap();
        assert!(!bytes.starts_with(b"SKVX"));
        assert!(!String::from_utf8_lossy(&bytes).contains(PACKAGE_PASSPHRASE));
    }
    assert_eq!(
        service.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept]
    );
    assert_eq!(audit_count(&service, AuditAction::VaultBackup).await, 0);
    assert_eq!(audit_count(&service, AuditAction::VaultRestore).await, 0);
}

#[test]
fn t058_unit_new_passphrases() {
    use crate::admin_api::vault::{fits_restore_upload, valid_new_passphrase};
    let archive = 32 * 1024 * 1024;
    let remaining = 16 * 1024 * 1024;
    assert!(fits_restore_upload(remaining, archive));
    assert!(!fits_restore_upload(remaining + 1, archive));
    assert!(fits_restore_upload(remaining + 1, archive - 1));
    for valid in ["Aa1!123456", "Aa1_中文测试🙂🙂", "aaaBBB333~", "Aa1[123456"] {
        assert!(valid_new_passphrase(valid));
    }
    for invalid in [
        "Aa1!12345", "Aa1!中文测试🙂", "AA1!123456", "aa1!123456",
        "Aa!abcdefg", "Aa1 123456", "Aa1。123456", "Aabbccdd!１",
    ] {
        assert!(!valid_new_passphrase(invalid));
    }
}

#[tokio::test]
async fn t058_retired_backup() {
    let service = Service::start_with_keys(20, true).await;
    seed_key(&service, "old-request");
    let pair = service.login(true).await;
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, _, bytes) = channel.transfer("vault.backup", PACKAGE_PASSPHRASE, &[]).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(bytes.is_empty());
    assert_eq!(audit_count(&service, AuditAction::VaultBackup).await, 0);
}

#[tokio::test]
async fn t058_integration_backup_denials_and_legacy_unlock() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let old = Service::start_with_keys_in(dir.clone(), 20, true).await;
    seed_key(&old, "legacy-vault");
    let path = test_vault_path(dir.path());
    old.stop().await;
    let service = Service::start_with_vault(dir, 20, true, false, true, path).await;
    let pair = service.login(true).await;
    let mut channel = Channel::connect(&service.url, &pair).await.unwrap();
    let original = std::str::from_utf8(VAULT_PASSPHRASE).unwrap();
    assert_eq!(channel.request("vault.unlock", json!(original)).await.0, StatusCode::OK);
    for bad in [
        json!({"backup_passphrase": PACKAGE_PASSPHRASE}),
        json!({"passphrase": "wrong", "backup_passphrase": PACKAGE_PASSPHRASE}),
        json!({"passphrase": original}),
        json!({"passphrase": original, "backup_passphrase": "short"}),
        json!({"passphrase": original, "backup_passphrase": "missingSpecial1"}),
        json!({"passphrase": original, "backup_passphrase": PACKAGE_PASSPHRASE, "extra": 1}),
        json!([original, PACKAGE_PASSPHRASE]),
    ] {
        let (status, body, bytes) = channel.transfer("vault.backup.v2", &bad.to_string(), &[]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(bytes.is_empty());
        assert!(!body.to_string().contains(original));
        assert!(!body.to_string().contains(PACKAGE_PASSPHRASE));
    }
    let mut temporary = pair.clone();
    let exp = now_secs() + 4;
    temporary["session"] = json!(session_until(exp));
    let mut expiring = Channel::connect(&service.url, &temporary).await.unwrap();
    let meta = json!({"passphrase": original, "backup_passphrase": PACKAGE_PASSPHRASE}).to_string();
    assert_eq!(expiring.offer("vault.backup.v2", meta.len(), 0).await, StatusCode::CONTINUE);
    while now_secs() < exp {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    expiring.chunk(meta.as_bytes(), 0).await;
    let (status, _, bytes) = expiring.result().await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(bytes.is_empty());
    assert_eq!(audit_count(&service, AuditAction::VaultBackup).await, 0);
    assert_eq!(backup(&service, &pair, PACKAGE_PASSPHRASE).await.0, StatusCode::OK);
}
