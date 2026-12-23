use super::*;

mod unit {
    use super::*;

    #[tokio::test]
    async fn t056_unit_append_preserves_policy_and_noop_revision() {
        use std::sync::atomic::{AtomicI64, Ordering};
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1).connect("sqlite::memory:").await.unwrap();
        initialize_schema(&pool).await.unwrap();
        let now = Arc::new(AtomicI64::new(1_800_000_000));
        let clock = now.clone();
        let manager = ClientCredentialManager::new_with_clock(
            pool, Arc::new(move || Ok(clock.load(Ordering::SeqCst))),
        ).await.unwrap();
        let previous = KeyId([1; 16]);
        let next = KeyId([2; 16]);
        let revision = |id| match manager.cache.read().unwrap().get(&id).unwrap() {
            Entry::Ready(policy) => policy.revision,
            Entry::Pending => panic!("unresolved authorization"),
        };
        let request = |index, scopes, allowed_keys| IssueRequest {
            client_id: ClientId([index; 16]),
            environment: Environment::Production,
            label: "agent".into(),
            issued_by: "admin".into(),
            expiry: Expiry::ForSeconds(60),
            policy: CredentialPolicy {
                scopes, allowed_keys, allowed_cidrs: vec!["192.0.2.0/24".parse().unwrap()],
                device_id: Some("synthetic".into()), rate_limit: Some(123),
                ..CredentialPolicy::default()
            },
        };
        let only = AllowedKeys::Only([previous].into_iter().collect());
        let item = manager.issue(request(1, Scopes::SIGN, only.clone())).await.unwrap();
        let id = item.credential.ak_id;
        let mut expected = item.credential.clone();
        let initial = revision(id);
        assert_eq!(manager.add_allowed_key(id, next, Some(1_800_000_000)).await,
            Err(CredentialError::InvalidState));
        assert_eq!(revision(id), initial);
        assert_eq!(manager.add_allowed_key(id, next, Some(1_800_000_001)).await, Ok(true));
        expected.policy.allowed_keys = AllowedKeys::Only([previous, next].into_iter().collect());
        assert_eq!(manager.add_allowed_key(id, next, None).await, Ok(false));
        assert_eq!(manager.get(id).await.unwrap(), Some(expected));
        assert_eq!(revision(id), initial + 1);
        let all = manager.issue(request(2, Scopes::SIGN, AllowedKeys::All)).await.unwrap().credential;
        let before = revision(all.ak_id);
        assert_eq!(manager.add_allowed_key(all.ak_id, next, None).await, Ok(false));
        assert_eq!(revision(all.ak_id), before);
        assert_eq!(manager.get(all.ak_id).await.unwrap(), Some(all));

        for index in 3..=6 {
            let scopes = if index == 3 { Scopes::LIST_KEYS } else { Scopes::SIGN };
            let id = manager.issue(request(index, scopes, only.clone())).await.unwrap().credential.ak_id;
            match index {
                4 => { manager.disable(id).await.unwrap(); }
                5 => { manager.revoke(id).await.unwrap(); }
                6 => { now.fetch_add(60, Ordering::SeqCst); }
                _ => {}
            }
            let before = (revision(id), manager.get(id).await.unwrap());
            assert_eq!(manager.add_allowed_key(id, next, None).await, Err(CredentialError::InvalidState));
            assert_eq!((revision(id), manager.get(id).await.unwrap()), before);
        }
    }

    #[test]
    fn t009_redacts() {
        let raw = "A".repeat(52);
        let text = format!("skv_ak_{}_{}", "ab".repeat(16), raw);
        let (id, secret) = parse_token(&text).unwrap();
        let issued = IssuedCredential::new(ClientCredential {
            ak_id: id, client_id: ClientId([0; 16]), environment: Environment::Production,
            label: "fixture".into(),
            issued_by: "test".into(), issued_at: 10, expires_at: None, rotated_at: None,
            revoked_at: None, state: CredentialState::Active, policy: CredentialPolicy::default(),
        }, secret);
        assert_eq!(issued.expose_token(), text);
        for protected in [format!("{issued:?}"), format!("{issued:#?}"),
            format!("{:?}", issued.credential),
            format!("{:?}", parse_token(&format!("{text}!")).unwrap_err())] {
            assert!(!protected.contains(&raw));
            assert!(!protected.contains(&text));
        }
        // A normal formatting path must stay unavailable, not merely undocumented.
        trait AmbiguousIfDisplay<T> { fn check() {} }
        impl<T: ?Sized> AmbiguousIfDisplay<()> for T {}
        impl<T: ?Sized + std::fmt::Display> AmbiguousIfDisplay<u8> for T {}
        let _ = <IssuedCredential as AmbiguousIfDisplay<_>>::check;
    }

    #[tokio::test]
    async fn t011_format_and_rng() {
        let encoded = token::make_secret(&mut |output: &mut [u8]| {
            assert_eq!(output.len(), 32);
            for (index, byte) in output.iter_mut().enumerate() { *byte = index as u8; }
            Ok(())
        }).unwrap();
        assert_eq!(encoded.as_str(), "AAAQEAYEAUDAOCAJBIFQYDIOB4IBCEQTCQKRMFYYDENBWHA5DYPQ");
        let digest = token::digest(&encoded);
        assert_eq!(digest.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            "34dcf2397eb6ded8af32e20ed159a82a9c80891412b91919a7124e7b14aad30d");
        let hex = "a7".repeat(16);
        let text = format!("skv_ak_{hex}_{encoded}", encoded = encoded.as_str());
        assert_eq!(parse_token(&text), Ok((AkId([0xa7; 16]), encoded.as_str())));
        for malformed in [
            format!("skv_ak_{}_{secret}", hex.to_uppercase(), secret = encoded.as_str()),
            format!("skv_ak_{}_{secret}", &hex[..16], secret = encoded.as_str()),
            format!("skv_ak_{hex}_{}", encoded.to_lowercase()),
            format!("{text}="),
            format!("{text}\n"),
            format!("{}R", &text[..text.len() - 1]),
            format!("{}0", &text[..text.len() - 1]),
            text[..text.len() - 1].to_string(),
        ] {
            assert_eq!(parse_token(&malformed), Err(CredentialError::Denied));
        }
        let pool = sqlx::sqlite::SqlitePoolOptions::new().connect_lazy("sqlite::memory:").unwrap();
        pool.close().await;
        // Any attempt to access this pool would return Storage, not Random.
        let manager = ClientCredentialManager {
            pool, cache: RwLock::new(HashMap::new()),
            writes: Mutex::new(()), instance: Arc::new(()), clock: Arc::new(|| Ok(10)),
        };
        let req = IssueRequest {
            client_id: ClientId([0; 16]), environment: Environment::Production,
            label: "fixture".into(), issued_by: "test".into(),
            expiry: Expiry::Default, policy: CredentialPolicy::default(),
        };
        for fail_len in [16, 32] {
            let mut draws = Vec::new();
            let result = manager.issue_with_random(req.clone(), |output| {
                draws.push(output.len());
                if output.len() == fail_len { return Err(CredentialError::Random); }
                output.fill(1);
                Ok(())
            }).await;
            assert_eq!(result.unwrap_err(), CredentialError::Random);
            if fail_len == 16 { assert_eq!(draws, [16]); }
            else { assert_eq!(draws, [16, 32]); }
            assert!(manager.cache.read().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn t013_sign_unbound_scope_and_schema() {
        assert_eq!(Scopes::parse_name("sign_unbound"), Ok(Scopes::SIGN_UNBOUND));
        assert_eq!(
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND).names(),
            vec!["sign", "sign_unbound"]
        );
        assert!(Scopes::parse_name("unknown").is_err());
        assert_eq!(Scopes::from_bits(31).unwrap().bits(), 31);
        assert!(Scopes::from_bits(32).is_err());
        assert!(Scopes::from_bits(-1).is_err());

        let mut policy = CredentialPolicy::default();
        assert!(policy.validate().is_ok());
        policy.scopes = Scopes::SIGN_UNBOUND;
        assert_eq!(policy.validate(), Err(CredentialError::InvalidInput));
        policy.scopes = Scopes::SIGN.union(Scopes::SIGN_UNBOUND);
        assert!(policy.validate().is_ok());

        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .max_connections(1)
            .connect("sqlite::memory:")
            .await
            .unwrap();
        initialize_schema(&pool).await.unwrap();
        let version: i64 = sqlx::query_scalar("PRAGMA user_version")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(version, 2);
        let manager = ClientCredentialManager::new(pool.clone()).await.unwrap();
        let issued = manager
            .issue(IssueRequest {
                client_id: ClientId([9; 16]),
                environment: Environment::Production,
                label: "unbound-fixture".into(),
                issued_by: "test".into(),
                expiry: Expiry::Default,
                policy: CredentialPolicy {
                    scopes: Scopes::SIGN.union(Scopes::SIGN_UNBOUND),
                    allowed_keys: AllowedKeys::All,
                    allowed_cidrs: Vec::new(),
                    device_id: None,
                    rate_limit: None,
                    ..CredentialPolicy::default()
                },
            })
            .await
            .unwrap();
        assert_eq!(
            issued.credential.policy.scopes,
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND)
        );
        let stored: i64 = sqlx::query_scalar("SELECT scopes FROM skv_client_credentials")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(stored, 17);
        let reopened = ClientCredentialManager::new(pool.clone()).await.unwrap();
        assert_eq!(
            reopened
                .get(issued.credential.ak_id)
                .await
                .unwrap()
                .unwrap()
                .policy
                .scopes,
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND)
        );
        for bad in [1, 3, 4] {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("bad-version.db");
            let options = sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&file)
                .create_if_missing(true);
            let other = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await
                .unwrap();
            initialize_schema(&other).await.unwrap();
            sqlx::query(&format!("PRAGMA user_version = {bad}"))
                .execute(&other)
                .await
                .unwrap();
            assert_eq!(
                initialize_schema(&other).await,
                Err(CredentialError::UnsupportedSchema)
            );
            other.close().await;
            let options = sqlx::sqlite::SqliteConnectOptions::new().filename(&file);
            let check = sqlx::sqlite::SqlitePoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await
                .unwrap();
            let after: i64 = sqlx::query_scalar("PRAGMA user_version")
                .fetch_one(&check)
                .await
                .unwrap();
            assert_eq!(after, bad);
            check.close().await;
        }
    }
}

mod dv {
    use super::*;
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicI64, Ordering};
    use std::time::Duration;
    use tempfile::TempDir;
    use tokio::sync::oneshot;

    const START: i64 = 1_780_000_000;
    const DAYS_90: i64 = 90 * 86_400;
    const KEY: KeyId = KeyId([1; 16]);
    const OTHER: KeyId = KeyId([2; 16]);

    struct Fixture {
        _dir: TempDir,
        file: PathBuf,
        pool: SqlitePool,
        time: Arc<AtomicI64>,
    }

    async fn connect(file: &Path) -> std::result::Result<SqlitePool, sqlx::Error> {
        let options = SqliteConnectOptions::new().filename(file).create_if_missing(true)
            .busy_timeout(Duration::from_secs(3));
        SqlitePoolOptions::new().max_connections(1).connect_with(options).await
    }

    impl Fixture {
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join("clients.db");
            let pool = connect(&file).await.unwrap();
            initialize_schema(&pool).await.unwrap();
            Self { _dir: dir, file, pool, time: Arc::new(AtomicI64::new(START)) }
        }

        async fn at(&self, pool: SqlitePool) -> ClientCredentialManager {
            let time = self.time.clone();
            ClientCredentialManager::new_with_clock(pool,
                Arc::new(move || Ok(time.load(Ordering::SeqCst))))
                .await.unwrap()
        }

        async fn manager(&self) -> ClientCredentialManager {
            self.at(self.pool.clone()).await
        }

        fn jump(&self, seconds: i64) {
            self.time.store(START + seconds, Ordering::SeqCst);
        }

        async fn reopen(&self) -> ClientCredentialManager {
            self.pool.close().await;
            let pool = connect(&self.file).await.unwrap();
            initialize_schema(&pool).await.unwrap();
            self.at(pool).await
        }
    }

    fn request(expiry: Expiry) -> IssueRequest {
        IssueRequest {
            client_id: ClientId([17; 16]), environment: Environment::Production,
            label: "synthetic-client".into(),
            issued_by: "synthetic-operator".into(), expiry,
            policy: CredentialPolicy {
                scopes: Scopes::SIGN.union(Scopes::LIST_KEYS),
                allowed_keys: AllowedKeys::Only([KEY].into_iter().collect()),
                device_id: Some("dev_fixture".into()), rate_limit: Some(600),
                ..CredentialPolicy::default()
            },
        }
    }

    async fn login(
        manager: &ClientCredentialManager, issued: &IssuedCredential, source: Option<IpAddr>,
    ) -> Result<AuthenticatedCredential> {
        let (id, secret) = parse_token(issued.expose_token()).unwrap();
        manager.verify_login(id, secret, source).await
    }

    #[tokio::test]
    async fn t004_issue_reopen_collision() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let mut req = request(Expiry::Default);
        req.policy.allowed_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
        for fail_len in [16, 32] {
            let result = manager.issue_with_random(req.clone(), |output| {
                if output.len() == fail_len { return Err(CredentialError::Random); }
                output.fill(17);
                Ok(())
            }).await;
            assert_eq!(result.unwrap_err(), CredentialError::Random);
            let count: i64 = sqlx::query_scalar("SELECT count(*) FROM skv_client_credentials")
                .fetch_one(&f.pool).await.unwrap();
            assert_eq!(count, 0);
        }
        let issued = manager.issue(req.clone()).await.unwrap();
        let (id, secret) = parse_token(issued.expose_token()).unwrap();
        let duplicate = manager.issue_with_random(req, |output| {
            if output.len() == 16 { output.copy_from_slice(&id.0); }
            else { output.fill(0x74); }
            Ok(())
        }).await;
        assert_eq!(duplicate.unwrap_err(), CredentialError::IdCollision);
        assert_eq!(manager.list(None).await.unwrap(), vec![issued.credential.clone()]);
        let digest: Vec<u8> = sqlx::query_scalar("SELECT secret_digest FROM skv_client_credentials")
            .fetch_one(&f.pool).await.unwrap();
        assert_eq!(digest, token::digest(secret));
        let view = format!("{:?}", manager.get(id).await.unwrap());
        assert!(!view.contains(secret));
        assert!(!view.contains(&format!("{digest:?}")));
        drop(manager);
        let reloaded = f.reopen().await;
        assert_eq!(reloaded.get(id).await.unwrap(), Some(issued.credential.clone()));
        let grant = login(&reloaded, &issued, Some("192.0.2.3".parse().unwrap())).await.unwrap();
        assert!(reloaded.check_sign_access(&grant, KEY).is_ok());
        reloaded.pool.close().await;
        let data = std::fs::read(&f.file).unwrap();
        for needle in [secret.as_bytes(), issued.expose_token().as_bytes()] {
            assert!(!data.windows(needle.len()).any(|window| window == needle));
        }
    }

    #[tokio::test]
    async fn fix025_absolute_expiry() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let req = request(Expiry::At(START + 10));
        f.jump(5);
        let issued = manager.issue(req).await.unwrap();
        assert_eq!(manager.get(issued.credential.ak_id).await.unwrap().unwrap().expires_at,
            Some(START + 10));
        let grant = login(&manager, &issued, None).await.unwrap();
        f.jump(10);
        assert_eq!(login(&manager, &issued, None).await.unwrap_err(), CredentialError::Denied);
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        let default = manager.issue(request(Expiry::Default)).await.unwrap();
        assert_eq!(default.credential.expires_at, Some(START + 10 + DAYS_90));
        assert_eq!(manager.issue(request(Expiry::Never)).await.unwrap().credential.expires_at, None);
    }

    #[tokio::test]
    async fn t005_finite_ttl() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let default = manager.issue(request(Expiry::Default)).await.unwrap();
        assert_eq!(default.credential.expires_at, Some(START + DAYS_90));
        for invalid in [0, -1, i64::MAX] {
            assert_eq!(manager.issue(request(Expiry::ForSeconds(invalid))).await.unwrap_err(),
                CredentialError::InvalidInput);
        }
        let finite = manager.issue(request(Expiry::ForSeconds(10))).await.unwrap();
        assert_eq!(finite.credential.expires_at, Some(START + 10));
        assert_eq!(manager.list(None).await.unwrap().len(), 2);
        f.jump(9);
        let grant = login(&manager, &finite, None).await.unwrap();
        assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
        let (id, secret) = parse_token(finite.expose_token()).unwrap();
        let wrong = parse_token(default.expose_token()).unwrap().1;
        let mut unknown = id;
        unknown.0[0] ^= 1;
        assert_eq!(manager.verify_login(unknown, secret, None).await.unwrap_err(), CredentialError::Denied);
        assert_eq!(manager.verify_login(id, wrong, None).await.unwrap_err(), CredentialError::Denied);
        f.jump(10);
        assert_eq!(login(&manager, &finite, None).await.unwrap_err(), CredentialError::Denied);
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        assert_eq!(manager.list(Some(CredentialStatus::Expired)).await.unwrap(), vec![finite.credential]);
    }

    #[tokio::test]
    async fn t006_lifecycle() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let issued = manager.issue(request(Expiry::ForSeconds(90))).await.unwrap();
        let id = issued.credential.ak_id;
        manager.disable(id).await.unwrap();
        assert_eq!(login(&manager, &issued, None).await.unwrap_err(), CredentialError::Denied);
        manager.enable(id).await.unwrap();
        assert!(login(&manager, &issued, None).await.is_ok());
        f.jump(1);
        let rotated = manager.rotate(id).await.unwrap();
        assert_eq!(rotated.credential.ak_id, id);
        assert_eq!(rotated.credential.expires_at, issued.credential.expires_at);
        assert_eq!(rotated.credential.policy, issued.credential.policy);
        assert_eq!(rotated.credential.rotated_at, Some(START + 1));
        assert!(login(&manager, &rotated, None).await.is_ok());
        assert_eq!(login(&manager, &issued, None).await.unwrap_err(), CredentialError::Denied);
        manager.revoke(id).await.unwrap();
        let digest: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT secret_digest FROM skv_client_credentials WHERE ak_id = ?")
            .bind(id.0.as_slice()).fetch_one(&f.pool).await.unwrap();
        assert!(digest.is_none());
        assert_eq!(login(&manager, &rotated, None).await.unwrap_err(), CredentialError::Denied);
        let short = manager.issue(request(Expiry::ForSeconds(1))).await.unwrap();
        manager.disable(short.credential.ak_id).await.unwrap();
        f.jump(2);
        assert_eq!(manager.enable(short.credential.ak_id).await.unwrap_err(), CredentialError::InvalidState);
        drop(manager);
        let reloaded = f.reopen().await;
        assert_eq!(reloaded.enable(id).await.unwrap_err(), CredentialError::InvalidState);
        assert_eq!(reloaded.rotate(id).await.unwrap_err(), CredentialError::InvalidState);
        assert_eq!(login(&reloaded, &rotated, None).await.unwrap_err(), CredentialError::Denied);
    }

    #[tokio::test]
    async fn t007_scopes_keys_and_identity() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let mut req = request(Expiry::Default);
        let issued = manager.issue(req.clone()).await.unwrap();
        let id = issued.credential.ak_id;
        let grant = login(&manager, &issued, Some("192.0.2.33".parse().unwrap())).await.unwrap();
        assert_eq!(grant.ak_id(), id);
        assert_eq!(grant.client_id(), req.client_id);
        assert_eq!(grant.device_id(), Some("dev_fixture"));
        assert_eq!(grant.scopes(), req.policy.scopes);
        assert_eq!(grant.allowed_keys(), &req.policy.allowed_keys);
        assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
        assert_eq!(manager.check_sign_access(&grant, OTHER), Err(CredentialError::Denied));

        req.policy = CredentialPolicy::default();
        manager.update_policy(id, req.policy.clone()).await.unwrap();
        let grant = login(&manager, &issued, None).await.unwrap();
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));

        req.policy.allowed_keys = AllowedKeys::All;
        req.policy.scopes = Scopes::LIST_KEYS;
        manager.update_policy(id, req.policy.clone()).await.unwrap();
        let grant = login(&manager, &issued, None).await.unwrap();
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        req.policy.scopes = Scopes::SIGN;
        manager.update_policy(id, req.policy).await.unwrap();
        let grant = login(&manager, &issued, None).await.unwrap();
        assert_eq!(manager.check_sign_access(&grant, OTHER), Ok(()));
    }

    #[tokio::test]
    async fn t008_storage_and_rollback() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let issued = manager.issue(request(Expiry::Default)).await.unwrap();
        let id = issued.credential.ak_id;
        let grant = login(&manager, &issued, None).await.unwrap();
        sqlx::query("CREATE TRIGGER fail_update BEFORE UPDATE ON skv_client_credentials
            BEGIN SELECT RAISE(ABORT, 'fixture write error'); END").execute(&f.pool).await.unwrap();
        assert_eq!(manager.rotate(id).await.unwrap_err(), CredentialError::Storage);
        assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
        assert_eq!(manager.get(id).await.unwrap().unwrap(), issued.credential);
        sqlx::query("DROP TRIGGER fail_update").execute(&f.pool).await.unwrap();
        drop(manager);
        let reloaded = f.reopen().await;
        assert!(login(&reloaded, &issued, None).await.is_ok());
        assert_eq!(reloaded.get(id).await.unwrap().unwrap(), issued.credential);

        // A database-enforced rollback can leave SQLx unable to confirm rollback itself.
        // The writer must not interpret it as permission to restore the cache.
        let grant = login(&reloaded, &issued, None).await.unwrap();
        sqlx::query("CREATE TRIGGER abort_tx BEFORE UPDATE ON skv_client_credentials
            BEGIN SELECT RAISE(ROLLBACK, 'fixture transaction error'); END")
            .execute(&reloaded.pool).await.unwrap();
        assert_eq!(reloaded.rotate(id).await.unwrap_err(), CredentialError::Storage);
        assert_eq!(reloaded.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        sqlx::query("DROP TRIGGER abort_tx").execute(&reloaded.pool).await.unwrap();

        let pool = reloaded.pool.clone();
        drop(reloaded);
        sqlx::query("PRAGMA user_version = 3").execute(&pool).await.unwrap();
        assert_eq!(initialize_schema(&pool).await, Err(CredentialError::UnsupportedSchema));
        assert_eq!(ClientCredentialManager::new(pool.clone()).await.err(),
            Some(CredentialError::UnsupportedSchema));
        let version: i64 = sqlx::query_scalar("PRAGMA user_version").fetch_one(&pool).await.unwrap();
        assert_eq!(version, 3);
        let original = b"fixture: not a SQLite database";
        let damaged = f.file.with_file_name("damaged.db");
        std::fs::write(&damaged, original).unwrap();
        if let Ok(damaged_pool) = connect(&damaged).await {
            assert!(initialize_schema(&damaged_pool).await.is_err());
            assert!(ClientCredentialManager::new(damaged_pool.clone()).await.is_err());
            damaged_pool.close().await;
        }
        assert_eq!(std::fs::read(&damaged).unwrap(), original);
    }

    #[tokio::test]
    async fn t010_works_without_pepper() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let issued = manager.issue(request(Expiry::Default)).await.unwrap();
        assert!(login(&manager, &issued, None).await.is_ok());
    }

    #[tokio::test]
    async fn t012_no_pool_access() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let issued = manager.issue(request(Expiry::ForSeconds(10))).await.unwrap();
        let grant = login(&manager, &issued, None).await.unwrap();
        let _only_connection = f.pool.acquire().await.unwrap();
        for _ in 0..10 {
            assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
            assert_eq!(manager.check_sign_access(&grant, OTHER), Err(CredentialError::Denied));
        }
        f.jump(10);
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        f.jump(9);
        manager.set_entry(issued.credential.ak_id, None).unwrap();
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
    }

    #[tokio::test]
    async fn t013_commit_window_and_cancel() {
        let f = Fixture::new().await;
        let manager = Arc::new(f.manager().await);
        let mut req = request(Expiry::Default);
        req.policy.allowed_keys = AllowedKeys::All;
        let issued = manager.issue(req.clone()).await.unwrap();
        let id = issued.credential.ak_id;
        let good_ip = Some("192.0.2.1".parse().unwrap());
        let other_ip = Some("198.51.100.1".parse().unwrap());
        let old = login(&manager, &issued, other_ip).await.unwrap();
        assert_eq!(manager.check_sign_access(&old, OTHER), Ok(()));

        let mut narrowed = req.policy;
        narrowed.allowed_keys = AllowedKeys::Only([KEY].into_iter().collect());
        narrowed.allowed_cidrs = vec!["192.0.2.0/24".parse().unwrap()];
        let (committed, wait_commit) = oneshot::channel();
        let writer = manager.clone();
        let new_policy = narrowed.clone();
        let task = tokio::spawn(async move {
            writer.mutate_then_publish(id, |row, _| {
                row.info.policy = new_policy;
                Ok(())
            }, async {
                committed.send(()).unwrap();
                std::future::pending::<()>().await;
            }).await
        });
        tokio::time::timeout(Duration::from_secs(5), wait_commit).await.unwrap().unwrap();
        assert_eq!(manager.get(id).await.unwrap().unwrap().policy, narrowed);
        for _ in 0..10 {
            assert_eq!(manager.check_sign_access(&old, OTHER), Err(CredentialError::Denied));
        }
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(manager.check_sign_access(&old, KEY), Err(CredentialError::Denied));
        assert_eq!(login(&manager, &issued, good_ip).await.unwrap_err(), CredentialError::Denied);

        manager.update_policy(id, narrowed).await.unwrap();
        assert_eq!(login(&manager, &issued, other_ip).await.unwrap_err(), CredentialError::Denied);
        let active = login(&manager, &issued, good_ip).await.unwrap();
        assert_eq!(manager.check_sign_access(&active, KEY), Ok(()));
        assert_eq!(manager.check_sign_access(&active, OTHER), Err(CredentialError::Denied));
        manager.disable(id).await.unwrap();
        assert_eq!(manager.check_sign_access(&active, KEY), Err(CredentialError::Denied));
        manager.enable(id).await.unwrap();
        assert_eq!(manager.check_sign_access(&active, KEY), Err(CredentialError::Denied));
        let fresh = login(&manager, &issued, good_ip).await.unwrap();
        let rotated = manager.rotate(id).await.unwrap();
        assert_eq!(manager.check_sign_access(&fresh, KEY), Err(CredentialError::Denied));
        assert_eq!(login(&manager, &issued, good_ip).await.unwrap_err(), CredentialError::Denied);
        let new = login(&manager, &rotated, good_ip).await.unwrap();
        manager.revoke(id).await.unwrap();
        assert_eq!(manager.check_sign_access(&new, KEY), Err(CredentialError::Denied));
        assert_eq!(login(&manager, &rotated, good_ip).await.unwrap_err(), CredentialError::Denied);
    }

    #[tokio::test]
    async fn t014_ip_allowlist() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let configured = ["192.0.2.7", "198.51.100.0/24", "2001:db8::9", "2001:db8:7::/48"];
        let mut req = request(Expiry::Default);
        req.policy.allowed_cidrs = configured.into_iter().map(str::parse).collect::<Result<_>>().unwrap();
        let issued = manager.issue(req.clone()).await.unwrap();
        let id = issued.credential.ak_id;
        for ip in ["192.0.2.7", "198.51.100.255", "2001:db8::9", "2001:db8:7:abcd::1"] {
            let grant = login(&manager, &issued, Some(ip.parse().unwrap())).await.unwrap();
            assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
        }
        for ip in ["192.0.2.8", "198.51.101.0", "2001:db8::8", "2001:db8:8::1"] {
            assert_eq!(login(&manager, &issued, Some(ip.parse().unwrap())).await.unwrap_err(),
                CredentialError::Denied);
        }
        assert_eq!(login(&manager, &issued, None).await.unwrap_err(), CredentialError::Denied);
        // Keep instance, revision, scope, key and status valid. Isolate the
        // sign-cache source defense, which a rejected login alone cannot test.
        let mut grant = login(&manager, &issued, Some("192.0.2.7".parse().unwrap())).await.unwrap();
        assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
        grant.source = Some("192.0.2.8".parse().unwrap());
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        grant.source = None;
        assert_eq!(manager.check_sign_access(&grant, KEY), Err(CredentialError::Denied));
        for malformed in ["192.0.2.7/33", "2001:db8::9/129", "192.0.2.7/", "bad", "192.0.2.7/24/0"] {
            // Typed callers must parse before issuing or applying an update.
            let issue = async {
                let mut candidate = req.clone();
                candidate.policy.allowed_cidrs = vec![malformed.parse()?];
                manager.issue(candidate).await
            };
            assert_eq!(issue.await.unwrap_err(), CredentialError::InvalidInput);
            let update = async {
                let mut policy = req.policy.clone();
                policy.allowed_cidrs = vec![malformed.parse()?];
                manager.update_policy(id, policy).await
            };
            assert_eq!(update.await.unwrap_err(), CredentialError::InvalidInput);
        }
        assert_eq!(manager.get(id).await.unwrap().unwrap().policy.allowed_cidrs, req.policy.allowed_cidrs);
        assert_eq!(manager.list(None).await.unwrap().len(), 1);
        req.policy.allowed_cidrs.clear();
        let unrestricted = manager.issue(req).await.unwrap();
        assert!(login(&manager, &unrestricted, None).await.is_ok());
    }

    #[tokio::test]
    async fn t015_never_expires() {
        let f = Fixture::new().await;
        let manager = f.manager().await;
        let mut req = request(Expiry::Never);
        req.policy.allowed_cidrs = vec!["192.0.2.7".parse().unwrap()];
        let issued = manager.issue(req.clone()).await.unwrap();
        let id = issued.credential.ak_id;
        assert_eq!(manager.get(id).await.unwrap().unwrap().expires_at, None);
        let stored: Option<i64> = sqlx::query_scalar("SELECT expires_at FROM skv_client_credentials")
            .fetch_one(&f.pool).await.unwrap();
        assert_eq!(stored, None);
        drop(manager);
        let manager = f.reopen().await;
        f.jump(DAYS_90 * 8);
        assert_eq!(manager.get(id).await.unwrap().unwrap().expires_at, None);
        assert_eq!(manager.list(Some(CredentialStatus::Active)).await.unwrap(), vec![issued.credential.clone()]);
        let source = Some("192.0.2.7".parse().unwrap());
        let grant = login(&manager, &issued, source).await.unwrap();
        assert_eq!(manager.check_sign_access(&grant, KEY), Ok(()));
        assert_eq!(manager.check_sign_access(&grant, OTHER), Err(CredentialError::Denied));
        assert_eq!(login(&manager, &issued, None).await.unwrap_err(), CredentialError::Denied);
        let mut no_sign = req.policy.clone();
        no_sign.scopes = Scopes::LIST_KEYS;
        manager.update_policy(id, no_sign).await.unwrap();
        let no_sign_grant = login(&manager, &issued, source).await.unwrap();
        assert_eq!(manager.check_sign_access(&no_sign_grant, KEY), Err(CredentialError::Denied));
        manager.update_policy(id, req.policy).await.unwrap();
        manager.disable(id).await.unwrap();
        assert_eq!(login(&manager, &issued, source).await.unwrap_err(), CredentialError::Denied);
        manager.enable(id).await.unwrap();
        assert!(login(&manager, &issued, source).await.is_ok());
        let rotated = manager.rotate(id).await.unwrap();
        assert_eq!(rotated.credential.expires_at, None);
        assert_eq!(login(&manager, &issued, source).await.unwrap_err(), CredentialError::Denied);
        assert!(login(&manager, &rotated, source).await.is_ok());
        manager.revoke(id).await.unwrap();
        assert_eq!(manager.enable(id).await.unwrap_err(), CredentialError::InvalidState);
        assert_eq!(login(&manager, &rotated, source).await.unwrap_err(), CredentialError::Denied);
    }

    #[tokio::test]
    async fn unit_t001_credential_notify_schema_policy_and_legacy_rejection() {
        use crate::alarm::ChannelName;
        use crate::notification::NotificationSetting;

        let f = Fixture::new().await;
        let app: i64 = sqlx::query_scalar("PRAGMA application_id").fetch_one(&f.pool).await.unwrap();
        let version: i64 = sqlx::query_scalar("PRAGMA user_version").fetch_one(&f.pool).await.unwrap();
        assert_eq!((app, version), (1397446211, 2));
        let rows = sqlx::query("PRAGMA table_info(skv_client_credentials)")
            .fetch_all(&f.pool)
            .await
            .unwrap();
        let columns: Vec<String> = rows
            .iter()
            .map(|row| {
                use sqlx::Row;
                row.try_get::<String, _>("name").unwrap()
            })
            .collect();
        let position = columns.iter().position(|name| name == "notify_on_sign").unwrap();
        assert_eq!(&columns[position..position + 2], ["notify_on_sign", "notify_channels"]);
        assert_eq!(columns.last().unwrap(), "auth_revision");

        let manager = f.manager().await;
        let channel = |name: &str| ChannelName::new(name).unwrap();
        let notify = NotificationSetting {
            enabled: true,
            channels: vec![channel("alpha"), channel("beta")],
        };
        let mut req = request(Expiry::Default);
        req.policy.notify = notify.clone();
        let issued = manager.issue(req.clone()).await.unwrap();
        let id = issued.credential.ak_id;
        assert_eq!(issued.credential.policy.notify, notify);
        let grant = login(&manager, &issued, None).await.unwrap();
        assert_eq!(grant.label(), "synthetic-client");
        assert_eq!(grant.notify(), &notify);
        let revision = |id| match manager.cache.read().unwrap().get(&id).unwrap() {
            Entry::Ready(policy) => policy.revision,
            Entry::Pending => panic!("unresolved authorization"),
        };
        let before_revision = revision(id);
        let digest_before: Vec<u8> =
            sqlx::query_scalar("SELECT secret_digest FROM skv_client_credentials WHERE ak_id = ?")
                .bind(id.0.as_slice())
                .fetch_one(&f.pool)
                .await
                .unwrap();
        let edit = |notify_on_sign, notify_channels| CredentialEdit {
            label: None,
            environment: None,
            expires_at: None,
            scopes: None,
            allowed_keys: None,
            allowed_cidrs: None,
            device_id: None,
            rate_limit: None,
            notify_on_sign,
            notify_channels,
        };
        assert_eq!(
            manager
                .update_credential(id, edit(Some(true), Some(Vec::new())))
                .await,
            Err(CredentialError::InvalidInput)
        );
        assert_eq!(revision(id), before_revision);
        assert_eq!(manager.get(id).await.unwrap().unwrap().policy.notify, notify);
        assert_eq!(
            manager
                .update_credential(
                    id,
                    edit(Some(false), Some(vec![channel("gamma"), channel("gamma")])),
                )
                .await,
            Err(CredentialError::InvalidInput)
        );
        assert_eq!(manager.get(id).await.unwrap().unwrap().policy.notify, notify);
        let updated = manager
            .update_credential(id, edit(Some(false), Some(vec![channel("gamma")])))
            .await
            .unwrap();
        assert_eq!(revision(id), before_revision + 1);
        assert_eq!(updated.policy.notify.channels, vec![channel("gamma")]);
        assert!(!updated.policy.notify.enabled);
        let digest_after: Vec<u8> =
            sqlx::query_scalar("SELECT secret_digest FROM skv_client_credentials WHERE ak_id = ?")
                .bind(id.0.as_slice())
                .fetch_one(&f.pool)
                .await
                .unwrap();
        assert_eq!(digest_before, digest_after);
        let grant = login(&manager, &issued, None).await.unwrap();
        assert_eq!(grant.notify(), &updated.policy.notify);
        drop(grant);
        drop(manager);
        let reopened = f.reopen().await;
        assert_eq!(reopened.get(id).await.unwrap().unwrap().policy.notify, updated.policy.notify);
        reopened.delete(id).await.unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM skv_client_credentials")
            .fetch_one(&reopened.pool)
            .await
            .unwrap();
        assert_eq!(count, 0);

        // A legacy v2 table without the new columns is rejected without rewriting.
        let legacy_file = f._dir.path().join("legacy-v2.db");
        let legacy = connect(&legacy_file).await.unwrap();
        sqlx::raw_sql(
            "CREATE TABLE skv_client_credentials (
               ak_id BLOB NOT NULL PRIMARY KEY CHECK(length(ak_id) = 16),
               client_id BLOB NOT NULL CHECK(length(client_id) = 16),
               environment TEXT NOT NULL
                   CHECK(environment IN ('production', 'staging', 'development')),
               label TEXT NOT NULL,
               issued_by TEXT NOT NULL,
               issued_at INTEGER NOT NULL CHECK(issued_at >= 0),
               expires_at INTEGER CHECK(expires_at > issued_at),
               rotated_at INTEGER CHECK(rotated_at >= issued_at),
               revoked_at INTEGER CHECK(revoked_at >= issued_at),
               state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 2),
               scopes INTEGER NOT NULL CHECK(scopes BETWEEN 0 AND 31),
               all_keys INTEGER NOT NULL CHECK(all_keys IN (0, 1)),
               key_ids BLOB NOT NULL CHECK(length(key_ids) % 16 = 0 AND
                   (all_keys = 0 OR length(key_ids) = 0)),
               allowed_cidrs TEXT NOT NULL,
               device_id TEXT,
               rate_limit INTEGER CHECK(rate_limit BETWEEN 1 AND 4294967295),
               secret_digest BLOB,
               auth_revision INTEGER NOT NULL CHECK(auth_revision >= 1),
               CHECK((state = 2 AND revoked_at IS NOT NULL AND secret_digest IS NULL) OR
                     (state <> 2 AND revoked_at IS NULL AND secret_digest IS NOT NULL AND
                      length(secret_digest) = 32))
             ) STRICT;
             PRAGMA application_id = 1397446211;
             PRAGMA user_version = 2;",
        )
        .execute(&legacy)
        .await
        .unwrap();
        legacy.close().await;
        let before = std::fs::read(&legacy_file).unwrap();
        let legacy_pool = connect(&legacy_file).await.unwrap();
        assert_eq!(
            initialize_schema(&legacy_pool).await,
            Err(CredentialError::UnsupportedSchema)
        );
        legacy_pool.close().await;
        assert_eq!(std::fs::read(&legacy_file).unwrap(), before);
    }
}
