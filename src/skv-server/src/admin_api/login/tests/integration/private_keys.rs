use super::{channel::Channel, *};
use crate::{
    audit::{AuditAction, AuditObject},
    key_management::{KeyAlgorithm, KeyId, KeyInfo, NewManagedKeyMetadata, SshSignatureAlgorithm},
};
use zeroize::Zeroizing;

const IMPORT: &str = "key.import";
const VIEW: &str = "key.private_view";
const KEYS: &str = "/api/admin/v1/keys";

fn password() -> &'static str {
    std::str::from_utf8(VAULT_PASSPHRASE).unwrap()
}

fn store(path: &Path) -> KeyStore {
    KeyStore::initialize_deferred(
        path,
        LocalSecret::new(VAULT_PASSPHRASE.to_vec()),
        KdfParams::from_memory_kib(1024).unwrap(),
    )
    .unwrap()
}

fn seed(store: &mut KeyStore, algorithm: KeyAlgorithm, expires: Option<u64>) -> KeyInfo {
    store
        .create_managed_key(
            algorithm,
            NewManagedKeyMetadata {
                comment: Some("synthetic".into()),
                purpose: None,
                expires,
            },
        )
        .unwrap()
}

fn material(algorithm: KeyAlgorithm) -> (KeyInfo, Zeroizing<Vec<u8>>) {
    let dir = tempfile::tempdir().unwrap();
    let mut source = store(&dir.path().join("private/vault.skv"));
    let key = seed(&mut source, algorithm, None);
    let bytes = source.private_openssh(key.id).unwrap();
    (key, bytes)
}

async fn fixture() -> (Service, Value, Channel, KeyInfo) {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let kept = seed(
        &mut store(&test_vault_path(dir.path())),
        KeyAlgorithm::Ed25519,
        None,
    );
    let service = Service::start_with_keys_in(dir, 20, true).await;
    let pair = service.login(true).await;
    let channel = Channel::connect(&service.url, &pair).await.unwrap();
    (service, pair, channel, kept)
}

fn view(id: KeyId, pass: &str) -> String {
    json!({"key_id": id.to_hex(), "passphrase": pass}).to_string()
}

fn import() -> String {
    json!({"passphrase":password(), "comment":"imported","purpose":"test"}).to_string()
}

fn safe(body: &Value) {
    let text = body.to_string();
    assert!(!text.contains("PRIVATE KEY") && !text.contains(password()));
}

async fn audit(service: &Service, action: AuditAction, ids: &[KeyId]) {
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
    let text = format!("{page:?}");
    assert!(!text.contains(password()) && !text.contains("PRIVATE KEY"));
    assert_eq!(page.entries.len(), ids.len());
    for id in ids {
        assert!(
            page.entries
                .iter()
                .any(|e| e.action == action && e.object == Some(AuditObject::Key(*id)))
        );
    }
}

async fn denied(channel: &mut Channel, op: &str, meta: &str, bytes: &[u8], status: u16) -> Value {
    let (code, body, data) = channel.transfer(op, meta, bytes).await;
    assert_eq!(code.as_u16(), status);
    assert!(data.is_empty());
    safe(&body);
    body
}

#[tokio::test]
async fn t055_rsa_management() {
    let (service, pair, _channel, _kept) = fixture().await;
    let request = |method, path: &str| {
        service.client.request(method, format!("{}{path}", service.url)).bearer_auth(access(&pair))
    };
    let get = |path: String| {
        let req = request(reqwest::Method::GET, &path);
        async move { req.send().await.unwrap().error_for_status().unwrap().json::<Value>().await.unwrap() }
    };
    let key: Value = request(reqwest::Method::POST, KEYS)
        .json(&json!({"algorithm":"ssh-rsa","comment":"RSA"}))
        .send().await.unwrap().error_for_status().unwrap().json().await.unwrap();
    let id = key["key_id"].as_str().unwrap();
    assert_eq!(key["algorithm"], "ssh-rsa");
    assert!(key["public_key"].as_str().unwrap().starts_with("ssh-rsa "));
    let path = format!("{KEYS}/{id}");
    assert_eq!(get(path.clone()).await, key);
    let query = format!("{KEYS}?algorithm=ssh-rsa");
    let page = get(query.clone()).await;
    assert_eq!(page["keys"].as_array().unwrap().len(), 1);
    assert_eq!(page["keys"][0]["key_id"], id);
    assert_eq!(page["summary"]["by_algorithm"]["ssh-rsa"], 1);
    assert_eq!(page["summary"]["total"], 2);
    let overview = get("/api/admin/v1/overview".into()).await;
    assert_eq!(overview["keys"]["by_algorithm"]["ssh-rsa"], 1);
    request(reqwest::Method::DELETE, &path).send().await.unwrap().error_for_status().unwrap();
    let page = get(query).await;
    assert!(page["keys"].as_array().unwrap().is_empty());
    assert_eq!(page["summary"]["by_algorithm"]["ssh-rsa"], 0);
}

#[tokio::test]
async fn t049_import_persistence_audit_and_conflict() {
    let (service, _, mut channel, kept) = fixture().await;
    let mut ids = vec![];
    for algorithm in KeyAlgorithm::SUPPORTED {
        let (source, bytes) = material(algorithm);
        let (code, body, binary) = channel.transfer(IMPORT, &import(), &bytes).await;
        assert_eq!(code, StatusCode::OK);
        assert!(binary.is_empty());
        safe(&body);
        assert_eq!(body["fingerprint"], source.fingerprint);
        assert_eq!(body["algorithm"], algorithm.name());
        assert_eq!(body["purpose"], "test");
        let id = KeyId::parse_hex(body["key_id"].as_str().unwrap()).unwrap();
        ids.push(id);
        let (code, body, output) = channel.transfer(VIEW, &view(id, password()), &[]).await;
        assert_eq!(code, StatusCode::OK);
        assert!(body.is_null());
        let output = Zeroizing::new(output);
        assert!(output.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
        // Reimport proves that the returned key has the same public identity.
        denied(&mut channel, IMPORT, &import(), &output, 409).await;
        denied(&mut channel, IMPORT, &import(), &bytes, 409).await;
    }
    let removed = seed(
        &mut service.keys().lock().unwrap(),
        KeyAlgorithm::Rsa,
        None,
    );
    let revoked = service
        .keys()
        .lock()
        .unwrap()
        .private_openssh(removed.id)
        .unwrap();
    service
        .keys()
        .lock()
        .unwrap()
        .delete_key(removed.id)
        .unwrap();
    denied(&mut channel, IMPORT, &import(), &revoked, 409).await;
    denied(&mut channel, IMPORT, &import(), b"not a key", 400).await;
    let invalid = json!({"passphrase":password(),"expires_at":1}).to_string();
    denied(&mut channel, IMPORT, &invalid, &revoked, 400).await;
    audit(&service, AuditAction::KeyImported, &ids).await;
    audit(&service, AuditAction::KeyPrivateViewed, &ids).await;
    drop(channel);
    let dir = service.dir.clone();
    service.stop().await;
    let restarted = Service::start_with_keys_in(dir, 20, true).await;
    let keys = restarted.keys();
    let store = keys.lock().unwrap();
    assert_eq!(store.list_keys().unwrap().len(), 1 + KeyAlgorithm::SUPPORTED.len());
    assert_eq!(store.get_key(kept.id).unwrap(), kept);
    for id in ids {
        let key = store.get_key(id).unwrap();
        assert_eq!(key.comment.as_deref(), Some("imported"));
        store
            .sign_at(
                id,
                SshSignatureAlgorithm::for_key(key.algorithm),
                b"probe",
                now_secs(),
            )
            .unwrap();
    }
}

#[tokio::test]
async fn t049_confirm_and_audit_failures() {
    let (service, pair, mut channel, kept) = fixture().await;
    let expired = seed(
        &mut service.keys().lock().unwrap(),
        KeyAlgorithm::EcdsaP256,
        Some(1),
    );
    let (_, bytes) = material(KeyAlgorithm::Ed25519);
    let wrong = json!({"passphrase":"incorrect"}).to_string();
    denied(&mut channel, IMPORT, &wrong, &bytes, 400).await;
    let (status, _, private) = channel
        .transfer(VIEW, &view(expired.id, password()), &[])
        .await;
    assert_eq!(status, StatusCode::OK);
    let private = Zeroizing::new(private);
    assert!(private.starts_with(b"-----BEGIN OPENSSH PRIVATE KEY-----"));
    service
        .keys()
        .lock()
        .unwrap()
        .delete_key(expired.id)
        .unwrap();
    for id in [expired.id, KeyId([0; 16])] {
        denied(&mut channel, VIEW, &view(id, password()), &[], 404).await;
    }
    audit(&service, AuditAction::KeyPrivateViewed, &[expired.id]).await;
    sqlx::query(
        "CREATE TRIGGER reject_audit BEFORE INSERT ON skv_audit_events
        BEGIN SELECT RAISE(ABORT, 'isolated audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    denied(&mut channel, VIEW, &view(kept.id, password()), &[], 503).await;
    let partial = denied(&mut channel, IMPORT, &import(), &bytes, 503).await;
    assert_eq!(partial["operation_completed"], true);
    let id = KeyId::parse_hex(partial["key_id"].as_str().unwrap()).unwrap();
    assert!(service.keys().lock().unwrap().get_key(id).is_ok());
    let mut other = Channel::connect(&service.url, &pair).await.unwrap();
    let before = service.keys().lock().unwrap().list_keys().unwrap();
    for _ in 0..2 {
        denied(&mut channel, VIEW, &view(kept.id, "wrong"), &[], 400).await;
        denied(&mut other, IMPORT, &wrong, &bytes, 400).await;
    }
    denied(&mut channel, VIEW, &view(kept.id, "wrong"), &[], 400).await;
    denied(&mut other, IMPORT, &import(), &bytes, 429).await;
    denied(&mut channel, VIEW, &view(kept.id, password()), &[], 429).await;
    assert_eq!(service.keys().lock().unwrap().list_keys().unwrap(), before);
    audit(&service, AuditAction::KeyPrivateViewed, &[expired.id]).await;
    audit(&service, AuditAction::KeyImported, &[]).await;
}

#[tokio::test]
async fn t049_locked_and_uninitialized() {
    for locked in [false, true] {
        let dir = Arc::new(tempfile::tempdir().unwrap());
        if locked {
            seed(
                &mut store(&dir.path().join("private/vault.skv")),
                KeyAlgorithm::Ed25519,
                None,
            );
        }
        let service = Service::start_private_vault_in(dir, 20, true).await;
        let mut channel = Channel::connect(&service.url, &service.login(true).await)
            .await
            .unwrap();
        let (_, bytes) = material(KeyAlgorithm::Ed25519);
        for (op, meta, file) in [
            (IMPORT, import(), bytes.as_slice()),
            (VIEW, view(KeyId([0; 16]), password()), &[][..]),
        ] {
            let body = denied(&mut channel, op, &meta, file, 423).await;
            assert_eq!(
                body["state"],
                if locked { "locked" } else { "uninitialized" }
            );
        }
        audit(&service, AuditAction::KeyImported, &[]).await;
        audit(&service, AuditAction::KeyPrivateViewed, &[]).await;
    }
}

#[tokio::test]
async fn t049_dv_channel_transfer_guards() {
    let (service, pair, mut first, kept) = fixture().await;
    let mut second = Channel::connect(&service.url, &pair).await.unwrap();
    let mut third = Channel::connect(&service.url, &pair).await.unwrap();
    let meta = import();
    let (_, key) = material(KeyAlgorithm::Ed25519);
    assert_eq!(
        first.request(IMPORT, Value::Null).await.0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        first.offer("key.unknown", 1, 0).await,
        StatusCode::FORBIDDEN
    );
    for stream in [&mut first, &mut second] {
        assert_eq!(
            stream.offer(IMPORT, meta.len(), key.len()).await,
            StatusCode::CONTINUE
        );
    }
    assert_eq!(third.offer(VIEW, 1, 0).await, StatusCode::TOO_MANY_REQUESTS);
    // The first frame has a nonzero offset. The second connection is abandoned.
    first
        .chunk(&[meta.as_bytes(), key.as_slice()].concat(), 1)
        .await;
    drop(first);
    drop(second);
    timeout(WAIT, async {
        loop {
            let status = third.offer(VIEW, 0, 0).await;
            if status == StatusCode::BAD_REQUEST {
                break;
            }
            assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(
        service.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept]
    );
    audit(&service, AuditAction::KeyImported, &[]).await;
}

#[tokio::test]
async fn t049_input_and_http_boundaries() {
    let (service, pair, mut channel, kept) = fixture().await;
    let mut invalid = pair.clone();
    invalid["session"] = json!("invalid");
    assert!(matches!(
        Channel::connect(&service.url, &invalid).await,
        Err(StatusCode::UNAUTHORIZED)
    ));
    for body in [
        r#"{}"#,
        r#"["password"]"#,
        r#"{"passphrase":"x","passphrase":"y"}"#,
        r#"{"passphrase":"x","alias":"alias"}"#,
        r#"{"passphrase":2}"#,
        r#"{"#,
        r#"{"passphrase":""}"#,
    ] {
        denied(&mut channel, IMPORT, body, b"x", 400).await;
    }
    for body in [
        import(),
        r#"{"passphrase":"x","key_id":"0"}"#.into(),
        json!({"passphrase":password(),"key_id":kept.id.to_hex(),"extra":1}).to_string(),
    ] {
        denied(&mut channel, VIEW, &body, &[], 400).await;
    }
    for (op, meta, file, expected) in [
        (IMPORT, 32769, 1, 413),
        (IMPORT, 1, 16385, 413),
        (VIEW, 1, 1, 400),
        (IMPORT, 1, 0, 400),
        (VIEW, 0, 0, 400),
    ] {
        assert_eq!(channel.offer(op, meta, file).await.as_u16(), expected);
    }
    audit(&service, AuditAction::KeyImported, &[]).await;
    audit(&service, AuditAction::KeyPrivateViewed, &[]).await;
    assert_eq!(
        service.keys().lock().unwrap().list_keys().unwrap(),
        vec![kept.clone()]
    );
    let base = format!("{}{KEYS}", service.url);
    let token = access(&pair);
    for path in [
        format!("{base}/import"),
        format!("{base}/{}/private", kept.id.to_hex()),
    ] {
        for request in [service.client.get(&path), service.client.post(&path)] {
            let response = request.bearer_auth(token).send().await.unwrap();
            assert!(!response.status().is_success());
            assert!(!response.text().await.unwrap().contains("PRIVATE KEY"));
        }
    }
    let created = service
        .client
        .post(&base)
        .bearer_auth(token)
        .json(&json!({"algorithm":"ssh-ed25519","comment":"ordinary"}))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    let path = format!("{base}/{}", created["key_id"].as_str().unwrap());
    for url in [&base, &path] {
        let data: Value = service
            .client
            .get(url)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json()
            .await
            .unwrap();
        safe(&data);
        assert!(
            data.to_string()
                .contains(created["key_id"].as_str().unwrap())
        );
    }
    service
        .client
        .delete(&path)
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(
        service
            .client
            .get(&path)
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::NOT_FOUND
    );
}

#[tokio::test]
async fn t058_dv_shared_backup_throttle() {
    let (service, pair, mut channel, key) = fixture().await;
    let mut other = Channel::connect(&service.url, &pair).await.unwrap();
    let (_, bytes) = material(KeyAlgorithm::Ed25519);
    let wrong_import = json!({"passphrase": "bad", "comment":"test"}).to_string();
    let wrong_view = view(key.id, "bad");
    let metadata = |pass: &str| json!({
        "passphrase": pass, "backup_passphrase": "Synthetic-Backup-1"
    }).to_string();
    let op = "vault.backup.v2";
    let wrong = metadata("bad");
    for other_op in [VIEW, IMPORT] {
        let (meta, file) = if other_op == VIEW {
            (&wrong_view, &[][..])
        } else {
            (&wrong_import, bytes.as_slice())
        };
        tokio::join!(
            denied(&mut channel, op, &wrong, &[], 400),
            denied(&mut other, other_op, meta, file, 400),
        );
    }
    denied(&mut channel, op, &wrong, &[], 400).await;
    denied(&mut other, VIEW, &view(key.id, password()), &[], 429).await;
    denied(&mut channel, op, &metadata(password()), &[], 429).await;
    assert!(service.keys().lock().unwrap().get_key(key.id).is_ok());
    // Exercise the actual sliding window. Reconnect without unlocking again.
    tokio::time::sleep(Duration::from_secs(61)).await;
    let mut retry = Channel::connect(&service.url, &pair).await.unwrap();
    let (status, _, archive) = retry.transfer(op, &metadata(password()), &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert!(archive.starts_with(b"SKVX"));
}
