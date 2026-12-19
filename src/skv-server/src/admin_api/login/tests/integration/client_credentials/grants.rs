use super::*;

fn managed_key(service: &Service, expires: Option<u64>) -> KeyInfo {
    service
        .keys()
        .lock()
        .unwrap()
        .create_managed_key(
            KeyAlgorithm::Ed25519,
            NewManagedKeyMetadata {
                comment: None,
                purpose: None,
                expires,
            },
        )
        .unwrap()
}

async fn expect_response(response: Response, status: StatusCode, body: Value) {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()["cache-control"], "no-store");
    // Compare the whole response without printing potentially sensitive fields.
    assert!(response.json::<Value>().await.unwrap() == body);
}

async fn rejected(response: Response, status: StatusCode) {
    expect_response(
        response,
        status,
        json!({"error": status.canonical_reason()}),
    )
    .await;
}

async fn unchanged(service: &Service, pair: &Value, ak: &str) {
    let response = admin_get(service, pair, &format!("{BASE}/{ak}")).await;
    assert_eq!(response.status(), StatusCode::OK);
    let detail: Value = response.json().await.unwrap();
    assert_eq!(detail["allowed_keys"], json!([KEY_HEX]));
    assert_eq!(detail["all_keys"], false);
}

async fn policy_audits(service: &Service) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT actor, object FROM main.skv_audit_events WHERE action = 'client_policy_changed'",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap()
}

#[tokio::test]
async fn t056_dv_admin_and_grant_boundaries() {
    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let key = managed_key(&service, None);
    let expired = managed_key(&service, Some(1));
    let original = base_body("development", Value::Null);
    let issued = issue(&service, &pair, original.clone()).await;
    let ak = issued["ak_id"].as_str().unwrap();
    let path = format!("{BASE}/{ak}/allowed-keys");
    let body = json!({"key_id": key.id.to_hex()});
    for token in [
        None,
        issued["token"].as_str(),
        pair["refresh_session"].as_str(),
    ] {
        let mut request = service.client.post(format!("{}{path}", service.url));
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        rejected(
            request.json(&body).send().await.unwrap(),
            StatusCode::UNAUTHORIZED,
        )
        .await;
    }
    let malformed = service
        .client
        .post(format!("{}{path}", service.url))
        .bearer_auth(access(&pair))
        .header("content-type", "application/json")
        .body("{")
        .send()
        .await
        .unwrap();
    rejected(malformed, StatusCode::BAD_REQUEST).await;
    for bad in [
        json!({}),
        json!({"key_id": "invalid"}),
        json!({"key_id": null}),
        json!([key.id.to_hex()]),
        json!({"key_id": key.id.to_hex(), "allowed_keys": []}),
    ] {
        rejected(
            admin_post(&service, &pair, &path, bad).await,
            StatusCode::BAD_REQUEST,
        )
        .await;
    }
    for (id, status) in [
        ("bad", StatusCode::BAD_REQUEST),
        (KEY_HEX, StatusCode::NOT_FOUND),
    ] {
        let url = format!("{BASE}/{id}/allowed-keys");
        rejected(
            admin_post(&service, &pair, &url, body.clone()).await,
            status,
        )
        .await;
    }
    for (id, status) in [
        ("b".repeat(32), StatusCode::NOT_FOUND),
        (expired.id.to_hex(), StatusCode::CONFLICT),
    ] {
        rejected(
            admin_post(&service, &pair, &path, json!({"key_id": id})).await,
            status,
        )
        .await;
    }

    for state in ["disable", "revoke", "list_only"] {
        let mut request = original.clone();
        if state == "list_only" {
            request["scopes"] = json!(["list_keys"]);
        }
        let client = issue(&service, &pair, request).await;
        let id = client["ak_id"].as_str().unwrap();
        if state != "list_only" {
            let url = format!("{BASE}/{id}/{state}");
            assert_eq!(
                admin_post(&service, &pair, &url, json!({})).await.status(),
                StatusCode::OK
            );
        }
        let url = format!("{BASE}/{id}/allowed-keys");
        rejected(
            admin_post(&service, &pair, &url, body.clone()).await,
            StatusCode::CONFLICT,
        )
        .await;
        unchanged(&service, &pair, id).await;
    }
    unchanged(&service, &pair, ak).await;
    assert!(policy_audits(&service).await.is_empty());

    // Reopen the same persisted vault without the shared, unlocked key store.
    let dir = service.dir.clone();
    let vault_path = test_vault_path(dir.path());
    service.stop().await;
    let locked = Service::start_with_vault(dir, 20, true, false, true, vault_path).await;
    let pair = locked.login(true).await;
    expect_response(
        admin_post(&locked, &pair, &path, body).await,
        StatusCode::LOCKED,
        json!({"error":"Locked", "state":"locked"}),
    )
    .await;
    unchanged(&locked, &pair, ak).await;
    assert!(policy_audits(&locked).await.is_empty());
}

#[tokio::test]
async fn t056_dv_write_and_audit_failure() {
    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let key = managed_key(&service, None);
    let issued = issue(&service, &pair, base_body("development", Value::Null)).await;
    let ak = issued["ak_id"].as_str().unwrap();
    let token = issued["token"].as_str().unwrap();
    let path = format!("{BASE}/{ak}/allowed-keys");
    let body = json!({"key_id": key.id.to_hex()});
    sqlx::query(
        "CREATE TRIGGER fail_grant BEFORE UPDATE ON skv_client_credentials
         BEGIN SELECT RAISE(ABORT, 'fixture write failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    rejected(
        admin_post(&service, &pair, &path, body.clone()).await,
        StatusCode::SERVICE_UNAVAILABLE,
    )
    .await;
    sqlx::query("DROP TRIGGER fail_grant")
        .execute(&service.storage.pool)
        .await
        .unwrap();
    unchanged(&service, &pair, ak).await;
    assert!(!verifies(&service, token, key.id).await);
    assert!(policy_audits(&service).await.is_empty());

    sqlx::query(
        "CREATE TRIGGER fail_grant_audit BEFORE INSERT ON main.skv_audit_events
         BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    expect_response(
        admin_post(&service, &pair, &path, body).await,
        StatusCode::SERVICE_UNAVAILABLE,
        json!({"error":"Service Unavailable", "operation_completed":true, "ak_id":ak}),
    )
    .await;
    assert!(verifies(&service, token, key.id).await);
    assert!(verifies(&service, token, KeyId::parse_hex(KEY_HEX).unwrap()).await);
    assert!(policy_audits(&service).await.is_empty());
}

async fn visible_keys(service: &Service, token: &str, expected: &[KeyId]) {
    let (status, result) = agent_get_keys(service, token).await;
    assert_eq!(status, StatusCode::OK);
    let keys = result["result"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), expected.len());
    for key in expected {
        assert!(keys.iter().any(|entry| entry["key_id"] == key.to_hex()));
    }
}

#[tokio::test]
async fn t056_integration_concurrent_grants_bindings_and_restart() {
    let service = Service::start_with_keys(20, true).await;
    let pair = service.login(true).await;
    let initial = managed_key(&service, None);
    let first = managed_key(&service, None);
    let second = managed_key(&service, None);
    let mut request = base_body("development", Value::Null);
    request["allowed_keys"] = json!([initial.id.to_hex()]);
    request["allowed_cidrs"] = json!([]);
    let selected = issue(&service, &pair, request.clone()).await;
    let other = issue(&service, &pair, request).await;
    let token = selected["token"].as_str().unwrap();
    let other_token = other["token"].as_str().unwrap();
    let ak = selected["ak_id"].as_str().unwrap();
    let path = format!("{BASE}/{ak}/allowed-keys");
    let host = TestHostKey::new(56);
    let session = b"client-grant-test";
    let old = create_agent_binding(&service, token, &host, session).await;
    assert_eq!(
        sign_with_binding(&service, token, &old, &initial, session, "alice")
            .await
            .0,
        StatusCode::OK
    );
    visible_keys(&service, token, &[initial.id]).await;
    let (left, right) = tokio::join!(
        admin_post(&service, &pair, &path, json!({"key_id": first.id.to_hex()})),
        admin_post(
            &service,
            &pair,
            &path,
            json!({"key_id": second.id.to_hex()})
        ),
    );
    for (response, key) in [(left, first.id), (right, second.id)] {
        expect_response(
            response,
            StatusCode::OK,
            json!({"ak_id":ak, "key_id":key.to_hex(), "added":true}),
        )
        .await;
    }
    let (status, denied) =
        sign_with_binding(&service, token, &old, &initial, session, "alice").await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(denied["error"]["code"], "DENIED");
    let current = create_agent_binding(&service, token, &host, session).await;
    expect_response(
        admin_post(&service, &pair, &path, json!({"key_id": first.id.to_hex()})).await,
        StatusCode::OK,
        json!({"ak_id":ak, "key_id":first.id.to_hex(), "added":false}),
    )
    .await;
    assert_eq!(
        sign_with_binding(&service, token, &current, &first, session, "alice")
            .await
            .0,
        StatusCode::OK
    );
    let expected = [initial.id, first.id, second.id];
    visible_keys(&service, token, &expected).await;
    visible_keys(&service, other_token, &[initial.id]).await;
    let object = format!(
        "credential:{}",
        b64url(&client_id_bytes(&selected["ak_id"]))
    );
    let audits = vec![("admin:admin".to_owned(), object); 2];
    assert_eq!(policy_audits(&service).await, audits);

    let dir = service.dir.clone();
    service.stop().await;
    let restarted = Service::start_with_keys_in(dir, 20, true).await;
    visible_keys(&restarted, token, &expected).await;
    visible_keys(&restarted, other_token, &[initial.id]).await;
    assert_eq!(policy_audits(&restarted).await, audits);
}
