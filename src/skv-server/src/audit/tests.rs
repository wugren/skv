use std::{net::Ipv4Addr, path::Path, time::Duration};

use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions, SqliteSynchronous,
};

use crate::{client_credentials::ClientId, key_management::KeyId};

use super::*;

mod dv016;

async fn connect(path: &Path) -> SqlitePool {
    SqlitePoolOptions::new()
        .max_connections(4)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(path)
                .create_if_missing(true)
                .journal_mode(SqliteJournalMode::Wal)
                .synchronous(SqliteSynchronous::Full)
                .busy_timeout(Duration::from_secs(5)),
        )
        .await
        .unwrap()
}

async fn fixture() -> (tempfile::TempDir, SqlitePool, AuditLog) {
    let dir = tempfile::tempdir().unwrap();
    let pool = connect(&dir.path().join("audit.sqlite")).await;
    let audit = AuditLog::open(pool.clone()).await.unwrap();
    (dir, pool, audit)
}

fn page(limit: u16) -> AuditQuery {
    AuditQuery { actor: None, action: None, before_seq: None, limit }
}

fn vault_event(actor: AuditActor, action: AuditAction) -> AuditEvent {
    AuditEvent { actor, action, object: Some(AuditObject::Vault), source_ip: None }
}

async fn reject_inserts(pool: &SqlitePool) {
    sqlx::query(
        "CREATE TRIGGER reject_audit_for_test BEFORE INSERT ON skv_audit_events
         BEGIN SELECT RAISE(ABORT, 'synthetic audit insert failure'); END",
    )
    .execute(pool)
    .await
    .unwrap();
}

mod dv {
    use std::sync::Arc;

    use super::*;

    #[tokio::test]
    async fn t002_persist_and_continue_after_reopen() {
        let (dir, pool, audit) = fixture().await;
        let columns: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM pragma_table_info('skv_audit_events') ORDER BY cid",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(columns, ["seq", "recorded_at_ms", "actor", "action", "object", "source"]);
        let tables: Vec<String> = sqlx::query_scalar(
            "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%'",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(tables, ["skv_audit_events"]);

        audit.record(vault_event(AuditActor::LocalUser(42), AuditAction::VaultLocked))
            .await
            .unwrap();
        let old_seq: i64 = sqlx::query_scalar("SELECT seq FROM skv_audit_events")
            .fetch_one(&pool)
            .await
            .unwrap();
        drop(audit);
        assert!(!pool.is_closed());
        pool.close().await;

        let pool = connect(&dir.path().join("audit.sqlite")).await;
        let audit = AuditLog::open(pool.clone()).await.unwrap();
        audit.record(vault_event(AuditActor::LocalUser(42), AuditAction::VaultUnlocked))
            .await
            .unwrap();
        let sequences: Vec<i64> = sqlx::query_scalar("SELECT seq FROM skv_audit_events ORDER BY seq")
            .fetch_all(&pool)
            .await
            .unwrap();
        assert_eq!(sequences.len(), 2);
        assert_eq!(sequences[0], old_seq);
        assert!(sequences[1] > old_seq);
        let result = audit.query(page(2)).await.unwrap();
        assert_eq!(result.entries[0].action, AuditAction::VaultUnlocked);
        assert_eq!(result.entries[1].action, AuditAction::VaultLocked);
        assert_eq!(result.next_before_seq, None);

        let incompatible = connect(&dir.path().join("incompatible.sqlite")).await;
        sqlx::query(
            "CREATE TABLE skv_audit_events (
                seq INTEGER, recorded_at_ms INTEGER, actor TEXT, action TEXT, object TEXT, source TEXT
            )",
        )
        .execute(&incompatible)
        .await
        .unwrap();
        assert!(matches!(AuditLog::open(incompatible.clone()).await, Err(AuditError::Storage)));
        let indexes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM sqlite_schema WHERE type = 'index' AND tbl_name = 'skv_audit_events'",
        )
        .fetch_one(&incompatible)
        .await
        .unwrap();
        assert_eq!(indexes, 0);
    }

    #[tokio::test]
    async fn t005_concurrent_appends_and_failed_insert() {
        let (_dir, pool, audit) = fixture().await;
        let audit = Arc::new(audit);
        let mut jobs = tokio::task::JoinSet::new();
        for uid in 1..=12 {
            let audit = Arc::clone(&audit);
            jobs.spawn(async move {
                audit.record(vault_event(AuditActor::LocalUser(uid), AuditAction::VaultLocked))
                    .await
            });
        }
        while let Some(outcome) = jobs.join_next().await {
            outcome.unwrap().unwrap();
        }
        let rows: Vec<(i64, String)> = sqlx::query_as(
            "SELECT seq, actor FROM skv_audit_events ORDER BY seq DESC",
        )
        .fetch_all(&pool)
        .await
        .unwrap();
        assert_eq!(rows.len(), 12);
        assert!(rows.windows(2).all(|pair| pair[0].0 > pair[1].0));
        let first = audit.query(page(5)).await.unwrap();
        assert_eq!(first.next_before_seq, Some(rows[4].0));
        let next = audit.query(AuditQuery { before_seq: first.next_before_seq, ..page(7) })
            .await
            .unwrap();
        assert_eq!(next.next_before_seq, None);
        let actual: Vec<_> = first.entries.into_iter().chain(next.entries)
            .map(|entry| entry.actor).collect();
        assert_eq!(
            actual.iter().map(|actor| actor.encode().unwrap()).collect::<Vec<_>>(),
            rows.into_iter().map(|(_, actor)| actor).collect::<Vec<_>>(),
        );
        let mut uids: Vec<_> = actual.into_iter().map(|actor| match actor {
            AuditActor::LocalUser(uid) => uid,
            other => panic!("expected local user, got {other:?}"),
        }).collect();
        uids.sort_unstable();
        assert_eq!(uids, (1..=12).collect::<Vec<_>>());

        reject_inserts(&pool).await;
        assert_eq!(audit.record(vault_event(AuditActor::System, AuditAction::VaultLocked)).await,
            Err(AuditError::Storage));
        sqlx::query("DROP TRIGGER reject_audit_for_test").execute(&pool).await.unwrap();
        audit.record(vault_event(AuditActor::System, AuditAction::VaultUnlocked)).await.unwrap();
        let result = audit.query(AuditQuery { actor: Some(AuditActor::System), ..page(5) })
            .await.unwrap();
        assert_eq!(result.entries.len(), 1);
        assert_eq!(result.entries[0].action, AuditAction::VaultUnlocked);
    }
}

mod integration {
    use std::sync::Arc;

    use ed25519_dalek::{SigningKey, pkcs8::EncodePrivateKey};
    use http::{HeaderMap, header::AUTHORIZATION};
    use serde_json::{Value, json};
    use skv_server::account::{self, AdminAuthenticator, AdminLoginRateLimitConfig};

    use crate::{
        HttpServerConfig, HyperHttpServer,
        alarm::AlarmId,
        client_credentials::{
            self, ClientCredentialManager, CredentialPolicy, Environment, Expiry, IssueRequest,
        },
    };

    use super::*;

    #[tokio::test]
    async fn t001_consumer_events_have_five_sanitized_fields() {
        let (dir, pool, audit) = fixture().await;
        let cred_pool = connect(&dir.path().join("credential.sqlite")).await;
        client_credentials::initialize_schema(&cred_pool).await.unwrap();
        let manager = ClientCredentialManager::new(cred_pool)
            .await.unwrap();
        let client_id = ClientId([3; 16]);
        let issued = manager.issue(IssueRequest {
            client_id, environment: Environment::Production, label: "sample client".into(),
            issued_by: "sample-admin".into(), expiry: Expiry::Default,
            policy: CredentialPolicy::default(),
        }).await.unwrap();
        let (ak_id, secret) = client_credentials::parse_token(issued.expose_token()).unwrap();
        let source_ip = Some("198.51.100.79".parse().unwrap());
        let authenticated = manager.verify_login(ak_id, secret, source_ip).await.unwrap();
        let actor = AuditActor::Client(authenticated.client_id());
        audit.record(AuditEvent {
            actor: actor.clone(), action: AuditAction::CredentialUse,
            object: Some(AuditObject::Credential(authenticated.ak_id())), source_ip,
        }).await.unwrap();
        assert!(manager.verify_login(ak_id, "synthetic-invalid", source_ip).await.is_err());
        audit.record(AuditEvent {
            actor: AuditActor::Unknown, action: AuditAction::AuthenticationDenied,
            object: None, source_ip,
        }).await.unwrap();
        let key = KeyId([12; 16]);
        audit.record(AuditEvent {
            actor, action: AuditAction::SignSucceeded, object: Some(AuditObject::Key(key)),
            source_ip: Some("::ffff:192.0.2.7".parse().unwrap()),
        }).await.unwrap();
        let device = AlarmId::new("sample-device").unwrap();
        audit.record(AuditEvent {
            actor: AuditActor::System, action: AuditAction::DeviceAnomaly,
            object: Some(AuditObject::Device(device.clone())),
            source_ip: Some("2001:db8:3:4:5:6:7:8".parse().unwrap()),
        }).await.unwrap();
        audit.record(vault_event(AuditActor::LocalUser(7), AuditAction::VaultBackup)).await.unwrap();
        assert_eq!(audit.record(AuditEvent {
            actor: AuditActor::System, action: AuditAction::CredentialUse,
            object: Some(AuditObject::Vault), source_ip: None,
        }).await, Err(AuditError::InvalidEvent));

        let records = audit.query(page(10)).await.unwrap().entries;
        assert_eq!(records.len(), 5);
        assert!(records.iter().all(|entry| entry.recorded_at_ms > 0));
        assert_eq!(records.iter().map(|entry| entry.action).collect::<Vec<_>>(), [
            AuditAction::VaultBackup, AuditAction::DeviceAnomaly, AuditAction::SignSucceeded,
            AuditAction::AuthenticationDenied, AuditAction::CredentialUse,
        ]);
        assert_eq!(records[0].actor, AuditActor::LocalUser(7));
        assert_eq!(records[0].object, Some(AuditObject::Vault));
        assert_eq!(records[0].source, None);
        assert_eq!(records[1].actor, AuditActor::System);
        assert_eq!(records[1].object, Some(AuditObject::Device(device)));
        assert_eq!(records[1].source.unwrap().to_string(), "2001:db8:3:4::/64");
        assert_eq!(records[2].actor, AuditActor::Client(client_id));
        assert_eq!(records[2].object, Some(AuditObject::Key(key)));
        assert_eq!(records[2].source.unwrap().to_string(), "192.0.2.0/24");
        assert_eq!(records[3].actor, AuditActor::Unknown);
        assert_eq!(records[3].object, None);
        assert_eq!(records[3].source.unwrap().to_string(), "198.51.100.0/24");
        assert_eq!(records[4].actor, AuditActor::Client(client_id));
        assert_eq!(records[4].object, Some(AuditObject::Credential(ak_id)));
        assert_eq!(records[4].source.unwrap().to_string(), "198.51.100.0/24");
        let stored: String = sqlx::query_scalar(
            "SELECT group_concat(actor || action || coalesce(object, '') || coalesce(source, '')) FROM skv_audit_events",
        ).fetch_one(&pool).await.unwrap();
        assert!(!stored.contains(secret));
        assert!(!stored.contains("198.51.100.79"));
    }

    #[tokio::test]
    async fn t003_callers_receive_audit_storage_failure() {
        let (_dir, pool, audit) = fixture().await;
        reject_inserts(&pool).await;

        // Exercise the caller contract at the module boundary. Vault lock and
        // signing are represented by synthetic business results in this fixture.
        async fn lock(audit: &AuditLog, locked: &mut bool) -> Result<()> {
            *locked = true;
            audit.record(vault_event(AuditActor::LocalUser(7), AuditAction::VaultLocked)).await
        }

        let mut locked = false;
        assert_eq!(lock(&audit, &mut locked).await, Err(AuditError::Storage));
        assert!(locked);
        for event in [
            AuditEvent {
                actor: AuditActor::Administrator("sample-admin".into()),
                action: AuditAction::AdminLogin, object: Some(AuditObject::ManagementAccount),
                source_ip: None,
            },
            AuditEvent {
                actor: AuditActor::Client(ClientId([3; 16])), action: AuditAction::SignSucceeded,
                object: Some(AuditObject::Key(KeyId([12; 16]))), source_ip: None,
            },
        ] {
            let response = audit.record(event).await.map(|()| "publish business success");
            assert_eq!(response, Err(AuditError::Storage));
        }
        let prior_denial: std::result::Result<(), &str> = Err("access refused");
        let write = audit.record(AuditEvent {
            actor: AuditActor::Unknown, action: AuditAction::AuthenticationDenied,
            object: None, source_ip: None,
        }).await;
        assert_eq!(write, Err(AuditError::Storage));
        assert_eq!(prior_denial.and(write.map_err(|_| "audit write error")), Err("access refused"));
        assert!(audit.query(page(10)).await.unwrap().entries.is_empty());
    }

    #[tokio::test]
    async fn t004_management_authentication_filters_and_pages() {
        let (_dir, _pool, audit) = fixture().await;
        let admin = AuditActor::Administrator("sample-admin".into());
        let other = AuditActor::Administrator("another-admin".into());
        for (actor, action, key) in [
            (admin.clone(), AuditAction::KeyLocked, 1),
            (admin.clone(), AuditAction::KeyUnlocked, 2),
            (other.clone(), AuditAction::KeyLocked, 3),
            (admin.clone(), AuditAction::KeyLocked, 4),
        ] {
            audit.record(AuditEvent {
                actor, action, object: Some(AuditObject::Key(KeyId([key; 16]))), source_ip: None,
            }).await.unwrap();
        }

        use base64::{Engine, engine::general_purpose::STANDARD};
        let private = SigningKey::from_bytes(&[67; 32]).to_pkcs8_der().unwrap();
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", address.port()));
        let config = serde_json::from_value(json!({
            "username": "sample-admin", "password": "synthetic-admin-password", "signing_key": STANDARD.encode(private.as_bytes()),
        })).unwrap();
        let limits = AdminLoginRateLimitConfig::new(Duration::from_secs(60), 8).unwrap();
        let auth = account::register(&mut server, config, limits).unwrap();

        async fn query_as_admin(
            auth: &AdminAuthenticator, headers: &HeaderMap, audit: &AuditLog, filter: AuditQuery,
        ) -> Option<AuditPage> {
            auth.authenticate(headers).await.ok()?;
            Some(audit.query(filter).await.unwrap())
        }

        assert!(query_as_admin(&auth, &HeaderMap::new(), &audit, page(10)).await.is_none());
        let serve = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            Arc::new(server).serve_connection(stream).await.unwrap();
        });
        let client = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(10)).build().unwrap();
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use sha2::{Digest, Sha256};
        let timestamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let inner: [u8; 32] = Sha256::digest(b"synthetic-admin-password").into();
        let mut hasher = Sha256::new();
        hasher.update(inner);
        hasher.update(timestamp.to_string().as_bytes());
        let outer: [u8; 32] = hasher.finalize().into();
        let digest: String = outer.iter().map(|byte| format!("{byte:02x}")).collect();
        let reply: Value = client.post(format!("http://{address}/account/login"))
            .json(&json!({
                "user_name": "sample-admin",
                "password": digest,
                "timestamp": timestamp,
                "login_nonce": URL_SAFE_NO_PAD.encode([31u8; 32]),
            }))
            .send().await.unwrap().json().await.unwrap();
        assert_eq!(reply["err"], 0);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, format!("Bearer {}", reply["result"]["session"].as_str().unwrap()).parse().unwrap());

        let by_actor = query_as_admin(&auth, &headers, &audit,
            AuditQuery { actor: Some(admin.clone()), ..page(10) }).await.unwrap();
        assert!(by_actor.entries.iter().all(|entry| entry.actor == admin));
        assert_eq!(by_actor.entries.into_iter().map(|entry| (entry.action, entry.object)).collect::<Vec<_>>(), [
            (AuditAction::KeyLocked, Some(AuditObject::Key(KeyId([4; 16])))),
            (AuditAction::KeyUnlocked, Some(AuditObject::Key(KeyId([2; 16])))),
            (AuditAction::KeyLocked, Some(AuditObject::Key(KeyId([1; 16])))),
        ]);
        let by_action = query_as_admin(&auth, &headers, &audit,
            AuditQuery { action: Some(AuditAction::KeyLocked), ..page(10) }).await.unwrap();
        assert!(by_action.entries.iter().all(|entry| entry.action == AuditAction::KeyLocked));
        assert_eq!(by_action.entries.into_iter().map(|entry| (entry.actor, entry.object)).collect::<Vec<_>>(), [
            (admin.clone(), Some(AuditObject::Key(KeyId([4; 16])))),
            (other, Some(AuditObject::Key(KeyId([3; 16])))),
            (admin.clone(), Some(AuditObject::Key(KeyId([1; 16])))),
        ]);
        let combined = |before_seq| AuditQuery {
            actor: Some(admin.clone()), action: Some(AuditAction::KeyLocked), before_seq, limit: 1,
        };
        let first = query_as_admin(&auth, &headers, &audit, combined(None)).await.unwrap();
        assert_eq!(first.entries[0].object, Some(AuditObject::Key(KeyId([4; 16]))));
        assert!(first.next_before_seq.is_some());
        let second = query_as_admin(&auth, &headers, &audit, combined(first.next_before_seq))
            .await.unwrap();
        assert_eq!(second.entries[0].object, Some(AuditObject::Key(KeyId([1; 16]))));
        assert_eq!(second.next_before_seq, None);
        assert_eq!(audit.query(page(0)).await, Err(AuditError::InvalidQuery));
        assert_eq!(audit.query(page(201)).await, Err(AuditError::InvalidQuery));
        assert_eq!(audit.query(AuditQuery { before_seq: Some(0), ..page(10) }).await,
            Err(AuditError::InvalidQuery));
        drop(client);
        serve.await.unwrap();
    }
}
