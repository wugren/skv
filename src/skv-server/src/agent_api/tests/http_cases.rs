use super::*;
use crate::logging::{EventKind, LogEntry, ReasonCode as LogReasonCode, SigningMode};

fn decode_blob_value(value: &Value) -> Vec<u8> {
    URL_SAFE_NO_PAD
        .decode(value.as_str().expect("expected base64url string").as_bytes())
        .unwrap()
}

fn history_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}


fn unbound_sign_body(key: &KeyInfo, data: &[u8], flags: u32) -> Value {
    json!({
        "public_key_blob": b64(&key.public_key),
        "data": b64(data),
        "flags": flags,
    })
}

#[tokio::test]
async fn dv_t005_binding_replay_expiry_and_isolation() {
    let grant = GrantKey {
        ak_id: AkId([1; 16]),
        client_id: ClientId([2; 16]),
        revision: 1,
        expires_at: None,
    };
    let key_a = KeyId([3; 16]);
    let key_b = KeyId([4; 16]);
    let store = BindingStore::new();
    let created = store
        .create(&grant, b"session-a".to_vec(), b"host".to_vec(), 1000)
        .unwrap();
    assert_eq!(created.expires_at, 1300);
    assert!(matches!(
        store.create(&grant, b"session-a".to_vec(), b"host".to_vec(), 1000),
        Err(BindingError::Replay)
    ));
    let _other_session = store
        .create(&grant, b"session-b".to_vec(), b"host".to_vec(), 1000)
        .unwrap();
    let lease = store
        .begin_sign(&created.id, &grant, key_a, b"data", 1000)
        .unwrap();
    assert!(matches!(
        store.begin_sign(&created.id, &grant, key_a, b"data", 1000),
        Err(LeaseError::Replay)
    ));
    store.release_unexecuted(lease);
    let lease = store
        .begin_sign(&created.id, &grant, key_a, b"data", 1000)
        .unwrap();
    store.commit_executed(lease);
    assert!(matches!(
        store.begin_sign(&created.id, &grant, key_a, b"data", 1000),
        Err(LeaseError::Replay)
    ));
    let lease = store
        .begin_sign(&created.id, &grant, key_b, b"other-data", 1000)
        .unwrap();
    store.commit_executed(lease);
    // Different data digests can proceed concurrently and are not arbitrarily capped.
    let parallel_a = store
        .begin_sign(&created.id, &grant, key_a, b"parallel-a", 1000)
        .unwrap();
    let parallel_b = store
        .begin_sign(&created.id, &grant, key_a, b"parallel-b", 1000)
        .unwrap();
    store.commit_executed(parallel_a);
    store.commit_executed(parallel_b);
    let mut leases = Vec::new();
    for index in 0..24u8 {
        leases.push(
            store
                .begin_sign(&created.id, &grant, key_b, &[index], 1000)
                .unwrap(),
        );
    }
    for lease in leases {
        store.commit_executed(lease);
    }
    for index in 0..24u8 {
        assert!(matches!(
            store.begin_sign(&created.id, &grant, key_b, &[index], 1000),
            Err(LeaseError::Replay)
        ));
    }
    let other_grant = GrantKey {
        ak_id: AkId([9; 16]),
        ..grant
    };
    assert!(matches!(
        store.session_and_host(&created.id, &other_grant, 1000),
        Err(BindingError::Denied)
    ));
    let next_revision = GrantKey { revision: 2, ..grant };
    assert!(matches!(
        store.begin_sign(&created.id, &next_revision, key_a, b"new", 1000),
        Err(LeaseError::Denied)
    ));
    assert!(matches!(
        store.session_and_host(&created.id, &grant, 1300),
        Err(BindingError::Denied)
    ));
    assert!(matches!(
        store.begin_sign(&created.id, &grant, key_a, b"new", 1300),
        Err(LeaseError::Denied)
    ));
    let _rebound = store
        .create(&grant, b"session-a".to_vec(), b"host".to_vec(), 1300)
        .unwrap();
    let capped = GrantKey {
        expires_at: Some(1500),
        ..grant
    };
    let created_cap = store
        .create(&capped, b"session-c".to_vec(), b"host".to_vec(), 1400)
        .unwrap();
    assert_eq!(created_cap.expires_at, 1500);
    let expired_credential = GrantKey {
        expires_at: Some(1400),
        ..grant
    };
    assert!(matches!(
        store.create(&expired_credential, b"session-d".to_vec(), b"host".to_vec(), 1400),
        Err(BindingError::Denied)
    ));
    assert!(matches!(
        BindingStore::new().session_and_host(&created.id, &grant, 1000),
        Err(BindingError::Denied)
    ));
    assert!(BindingStore::decode_id("not-a-binding").is_none());

    let service = TestService::start(true).await;
    let key1 = service.add_key(KeyAlgorithm::Ed25519, Some("first"), None).await;
    let key2 = service.add_key(KeyAlgorithm::EcdsaP256, Some("second"), None).await;
    let token_a = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id, key2.id], None, &[])
        .await;
    let token_b = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id, key2.id], None, &[])
        .await;
    let host = HostKey::new_ed25519(33);
    let session = b"http-replay-session";
    let binding_id = create_binding(&service, &token_a, &host, session).await;
    let signature = host.sign(session);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/bindings",
            &token_a,
            &bind_body(&host, session, &signature, false),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "REPLAY");

    let data = login_data(session, "alice", &key1, None);
    let body = sign_body(&binding_id, &key1, &data, 0);
    let (status, _, value) = service.post_json("/api/agent/v1/sign", &token_b, &body).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let (first, second) = tokio::join!(
        service.post_json("/api/agent/v1/sign", &token_a, &body),
        service.post_json("/api/agent/v1/sign", &token_a, &body),
    );
    let mut statuses = [first.0, second.0];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let success = if first.0 == StatusCode::OK { &first } else { &second };
    let conflict = if first.0 == StatusCode::CONFLICT { &first } else { &second };
    assert_eq!(conflict.2["error"]["code"], "REPLAY");
    let signature_blob = decode_blob_value(&success.2["result"]["signature_blob"]);
    assert!(verify_ed25519(&key1, &data, &signature_blob));

    let (status, _, value) = service.post_json("/api/agent/v1/sign", &token_a, &body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "REPLAY");

    let data2 = login_data(session, "bob", &key2, None);
    let body2 = sign_body(&binding_id, &key2, &data2, 0);
    let (status, _, value) = service.post_json("/api/agent/v1/sign", &token_a, &body2).await;
    assert_eq!(status, StatusCode::OK, "second key failed: {value}");
    let signature_blob = decode_blob_value(&value["result"]["signature_blob"]);
    assert!(verify_p256(&key2, &data2, &signature_blob));

    let parallel_a = login_data(session, "carol", &key1, None);
    let parallel_b = login_data(session, "dave", &key1, None);
    let parallel_body_a = sign_body(&binding_id, &key1, &parallel_a, 0);
    let parallel_body_b = sign_body(&binding_id, &key1, &parallel_b, 0);
    let (result_a, result_b) = tokio::join!(
        service.post_json("/api/agent/v1/sign", &token_a, &parallel_body_a),
        service.post_json("/api/agent/v1/sign", &token_a, &parallel_body_b),
    );
    assert_eq!(result_a.0, StatusCode::OK, "parallel A failed: {}", result_a.2);
    assert_eq!(result_b.0, StatusCode::OK, "parallel B failed: {}", result_b.2);
    assert!(verify_ed25519(
        &key1,
        &parallel_a,
        &decode_blob_value(&result_a.2["result"]["signature_blob"])
    ));
    assert!(verify_ed25519(
        &key1,
        &parallel_b,
        &decode_blob_value(&result_b.2["result"]["signature_blob"])
    ));
}

#[tokio::test]
async fn dv_t007_keys_filtering_and_sign_only_credentials() {
    let service = TestService::start(true).await;
    let key1 = service.add_key(KeyAlgorithm::Ed25519, Some("ops key"), None).await;
    let key2 = service
        .add_key(KeyAlgorithm::EcdsaP256, Some("hidden key"), None)
        .await;
    let expired = service
        .add_key(KeyAlgorithm::Ed25519, Some("expired key"), Some(1))
        .await;
    let token_a = service
        .issue(
            Scopes::SIGN.union(Scopes::LIST_KEYS),
            &[key1.id, expired.id],
            None,
            &[],
        )
        .await;
    let (status, _, value) = service.get_keys(&token_a).await;
    assert_eq!(status, StatusCode::OK);
    let keys = value["result"]["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].as_object().unwrap().len(), 4);
    assert_eq!(keys[0]["key_id"], key1.id.to_hex());
    assert_eq!(keys[0]["algorithm"], "ssh-ed25519");
    assert_eq!(keys[0]["comment"], "ops key");
    assert!(keys[0].get("alias").is_none());
    assert_eq!(
        decode_blob_value(&keys[0]["public_key_blob"]),
        key1.public_key
    );

    let token_empty = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[], None, &[])
        .await;
    let (status, _, value) = service.get_keys(&token_empty).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(value["result"]["keys"].as_array().unwrap().len(), 0);

    let token_sign_only = service
        .issue(Scopes::SIGN, &[key1.id], None, &[])
        .await;
    let (status, _, value) = service.get_keys(&token_sign_only).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
    let host = HostKey::new_ed25519(41);
    let session = b"sign-only-session";
    let binding_id = create_binding(&service, &token_sign_only, &host, session).await;
    let data = login_data(session, "known-key-user", &key1, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token_sign_only,
            &sign_body(&binding_id, &key1, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sign-only failed: {value}");
    let signature_blob = decode_blob_value(&value["result"]["signature_blob"]);
    assert!(verify_ed25519(&key1, &data, &signature_blob));

    let token_list_only = service.issue(Scopes::LIST_KEYS, &[key1.id], None, &[]).await;
    let (status, _, value) = service.get_keys(&token_list_only).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
    let (status, _, _) = service
        .post_json(
            "/api/agent/v1/bindings",
            &token_list_only,
            &bind_body(&host, b"s2", &host.sign(b"s2"), false),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let session3 = b"unauthorized-key-session";
    let binding3 = create_binding(&service, &token_a, &host, session3).await;
    let data3 = login_data(session3, "alice", &key2, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token_a,
            &sign_body(&binding3, &key2, &data3, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
}

#[tokio::test]
async fn dv_t008_host_binding_and_login_validation() {
    let service = TestService::start(true).await;
    let key_ed = service.add_key(KeyAlgorithm::Ed25519, Some("ed"), None).await;
    let key_p256 = service
        .add_key(KeyAlgorithm::EcdsaP256, Some("p256"), None)
        .await;
    let token = service
        .issue(
            Scopes::SIGN.union(Scopes::LIST_KEYS),
            &[key_ed.id, key_p256.id],
            None,
            &[],
        )
        .await;
    let ed_host = HostKey::new_ed25519(51);
    let ed_host_other = HostKey::new_ed25519(52);
    let p256_host = HostKey::new_ecdsa(53);

    let session_ed = b"ed25519-session";
    let binding_ed = create_binding(&service, &token, &ed_host, session_ed).await;
    let data_ed = login_data(session_ed, "alice", &key_ed, Some(&ed_host.blob()));
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_ed, &key_ed, &data_ed, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "hostbound ed failed: {value}");
    assert!(verify_ed25519(
        &key_ed,
        &data_ed,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));

    let session_p256 = b"p256-session";
    let binding_p256 = create_binding(&service, &token, &p256_host, session_p256).await;
    let data_p256 = login_data(session_p256, "bob", &key_p256, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_p256, &key_p256, &data_p256, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "standard p256 failed: {value}");
    assert!(verify_p256(
        &key_p256,
        &data_p256,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));

    let forged = bind_body(&ed_host, b"forged-session", &ed_host_other.sign(b"forged-session"), false);
    let (status, _, value) = service.post_json("/api/agent/v1/bindings", &token, &forged).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let forwarding_session = b"forwarding-session";
    let forwarding = bind_body(
        &ed_host,
        forwarding_session,
        &ed_host.sign(forwarding_session),
        true,
    );
    let (status, _, value) = service.post_json("/api/agent/v1/bindings", &token, &forwarding).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let mut rsa_blob = Vec::new();
    ssh_string(&mut rsa_blob, b"ssh-rsa");
    ssh_string(&mut rsa_blob, &[1, 2, 3]);
    let unsupported = json!({
        "host_key_blob": b64(&rsa_blob),
        "ssh_session_id": b64(b"rsa-session"),
        "host_signature": b64(&[1, 2, 3]),
        "is_forwarding": false,
    });
    let (status, _, value) = service.post_json("/api/agent/v1/bindings", &token, &unsupported).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
    let malformed = json!({
        "host_key_blob": b64(&[1, 2, 3]),
        "ssh_session_id": b64(b"malformed-session"),
        "host_signature": b64(&[1, 2, 3]),
        "is_forwarding": false,
    });
    let (status, _, value) = service.post_json("/api/agent/v1/bindings", &token, &malformed).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let mismatched = login_data(b"different-session", "alice", &key_ed, Some(&ed_host.blob()));
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_ed, &key_ed, &mismatched, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let wrong_host = login_data(session_ed, "alice", &key_ed, Some(&ed_host_other.blob()));
    let (status, _, _) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_ed, &key_ed, &wrong_host, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let wrong_key_data = login_data(session_ed, "alice", &key_p256, None);
    let (status, _, _) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_ed, &key_ed, &wrong_key_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_ed, &key_ed, &data_ed, 1),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");
    let malformed_data = json!({
        "binding_id": binding_ed,
        "public_key_blob": b64(&key_ed.public_key),
        "data": b64(&[0, 0]),
        "flags": 0,
    });
    let (status, _, value) = service.post_json("/api/agent/v1/sign", &token, &malformed_data).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");
}

#[tokio::test]
async fn dv_t010_no_destination_rules_and_existing_source_limits() {
    let service = TestService::start(true).await;
    let key1 = service.add_key(KeyAlgorithm::Ed25519, Some("first"), None).await;
    let key2 = service.add_key(KeyAlgorithm::Ed25519, Some("second"), None).await;
    let token = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id], None, &[])
        .await;
    let host1 = HostKey::new_ed25519(61);
    let host2 = HostKey::new_ecdsa(62);
    let session1 = b"target-one-session";
    let binding1 = create_binding(&service, &token, &host1, session1).await;
    let data1 = login_data(session1, "alice", &key1, Some(&host1.blob()));
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding1, &key1, &data1, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "first target failed: {value}");

    let session2 = b"target-two-session";
    let binding2 = create_binding(&service, &token, &host2, session2).await;
    let data2 = login_data(session2, "root", &key1, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding2, &key1, &data2, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "second target failed: {value}");

    let session3 = b"unauthorized-target-session";
    let binding3 = create_binding(&service, &token, &host1, session3).await;
    let data3 = login_data(session3, "alice", &key2, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding3, &key2, &data3, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let restricted = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id], None, &["10.0.0.0/8"])
        .await;
    let (status, _, value) = service.get_keys(&restricted).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "AUTH_FAILED");
    let (status, _, _) = service
        .post_json(
            "/api/agent/v1/bindings",
            &restricted,
            &bind_body(&host1, b"restricted-session", &host1.sign(b"restricted-session"), false),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let loopback = service
        .issue(
            Scopes::SIGN.union(Scopes::LIST_KEYS),
            &[key1.id],
            None,
            &["127.0.0.0/8"],
        )
        .await;
    let (status, _, _) = service.get_keys(&loopback).await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn dv_t013_default_registration_and_legacy_data() {
    let service = TestService::start(true).await;
    let key = service.add_key(KeyAlgorithm::Ed25519, Some("legacy"), None).await;
    let token = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key.id], None, &[])
        .await;
    let tables_before: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap();
    for _ in 0..5 {
        let (status, _, _) = service.get_keys(&token).await;
        assert_eq!(status, StatusCode::OK);
    }
    let host = HostKey::new_ed25519(71);
    let session = b"legacy-data-session";
    let binding = create_binding(&service, &token, &host, session).await;
    let data = login_data(session, "alice", &key, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding, &key, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sign failed: {value}");
    let tables_after: Vec<String> = sqlx::query_scalar(
        "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(tables_before, tables_after);
    let admin_token = service.admin_token().await;
    let (status, _, _) = service
        .request(
            reqwest::Method::GET,
            "/api/admin/v1/keys",
            &[("authorization", &format!("Bearer {admin_token}"))],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn integration_t004_http_contract_and_limits() {
    let service = TestService::start(true).await;
    let key = service.add_key(KeyAlgorithm::Ed25519, Some("contract"), None).await;
    let token = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key.id], None, &[])
        .await;
    let host = HostKey::new_ed25519(81);
    let session = b"contract-session";
    let signature = host.sign(session);

    let (status, headers, value) = service.get_keys(&token).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(value["result"]["keys"].is_array());
    assert!(value.get("error").is_none());

    let (status, _, value) = service
        .request(
            reqwest::Method::GET,
            "/api/agent/v1/keys?limit=1",
            &[("authorization", &format!("Bearer {token}"))],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let (status, headers, value) = service
        .post_json(
            "/api/agent/v1/bindings",
            &token,
            &bind_body(&host, session, &signature, false),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bind failed: {value}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    let binding_id = value["result"]["binding_id"].as_str().unwrap().to_owned();
    assert!(value["result"]["expires_at"].as_u64().is_some());

    let data = login_data(session, "carol", &key, None);
    let sign = sign_body(&binding_id, &key, &data, 0);
    let (status, headers, value) = service
        .post_json("/api/agent/v1/sign", &token, &sign)
        .await;
    assert_eq!(status, StatusCode::OK, "sign failed: {value}");
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert!(verify_ed25519(
        &key,
        &data,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));

    let auth_header = format!("Bearer {token}");
    let headers = [("authorization", auth_header.as_str())];
    let (status, _, value) = service
        .request(
            reqwest::Method::POST,
            "/api/agent/v1/bindings",
            &[("authorization", auth_header.as_str()), ("content-type", "text/plain")],
            Some("{}".to_string()),
        )
        .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(value["error"]["code"], "UNSUPPORTED_MEDIA_TYPE");
    let (status, _, value) = service
        .request(
            reqwest::Method::POST,
            "/api/agent/v1/bindings",
            &headers,
            Some("{}".to_string()),
        )
        .await;
    assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    assert_eq!(value["error"]["code"], "UNSUPPORTED_MEDIA_TYPE");

    let valid_bind = bind_body(&host, b"contract-invalid", &host.sign(b"contract-invalid"), false);
    let mut unknown = valid_bind.clone();
    unknown["extra"] = json!("field");
    let raw_valid = valid_bind.to_string();
    let duplicate = format!(
        "{{\"host_key_blob\":\"{}\",\"host_key_blob\":\"{}\",\"ssh_session_id\":\"{}\",\"host_signature\":\"{}\",\"is_forwarding\":false}}",
        valid_bind["host_key_blob"].as_str().unwrap(),
        valid_bind["host_key_blob"].as_str().unwrap(),
        valid_bind["ssh_session_id"].as_str().unwrap(),
        valid_bind["host_signature"].as_str().unwrap(),
    );
    let padded = {
        let mut value = valid_bind.clone();
        value["host_key_blob"] = json!(format!("{}=", value["host_key_blob"].as_str().unwrap()));
        value
    };
    let mut wrong_type = valid_bind.clone();
    wrong_type["is_forwarding"] = json!("false");
    let mut missing = valid_bind.clone();
    missing.as_object_mut().unwrap().remove("host_signature");
    let invalid_bodies: Vec<String> = vec![
        "{\"host_key_blob\":".to_string(),
        format!("{raw_valid}{{}}"),
        unknown.to_string(),
        duplicate,
        padded.to_string(),
        wrong_type.to_string(),
        missing.to_string(),
    ];
    for body in invalid_bodies {
        let (status, headers, value) = service
            .request(
                reqwest::Method::POST,
                "/api/agent/v1/bindings",
                &[("authorization", auth_header.as_str()), ("content-type", "application/json")],
                Some(body),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "invalid body accepted: {value}");
        assert_eq!(history_header(&headers, "cache-control"), Some("no-store"));
        assert_eq!(value["error"]["code"], "INVALID_REQUEST");
    }

    let huge = "a".repeat(1024 * 1024 + 1);
    let (status, _, value) = service
        .request(
            reqwest::Method::POST,
            "/api/agent/v1/bindings",
            &[("authorization", auth_header.as_str()), ("content-type", "application/json")],
            Some(huge),
        )
        .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(value["error"]["code"], "TOO_LARGE");

    let (status, _, _) = service
        .request(reqwest::Method::GET, "/api/agent/v1/bindings", &headers, None)
        .await;
    assert!(matches!(status, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED));
    let (status, _, _) = service
        .request(reqwest::Method::POST, "/api/agent/v1/keys", &headers, Some("{}".to_string()))
        .await;
    assert!(matches!(status, StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED));
    let (status, _, _) = service
        .request(reqwest::Method::GET, "/api/agent/v1/unknown", &headers, None)
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn integration_t011_revocation_expiry_key_delete_and_lock() {
    let service = TestService::start(true).await;
    let key1 = service.add_key(KeyAlgorithm::Ed25519, Some("one"), None).await;
    let key2 = service.add_key(KeyAlgorithm::Ed25519, Some("two"), None).await;
    let token = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id, key2.id], None, &[])
        .await;
    let (ak_id, _) = client_credentials::parse_token(&token).unwrap();
    let host = HostKey::new_ed25519(91);
    let session1 = b"revocation-session-one";
    let binding1 = create_binding(&service, &token, &host, session1).await;
    let session2 = b"revocation-session-two";
    let binding2 = create_binding(&service, &token, &host, session2).await;
    let data1 = login_data(session1, "alice", &key1, None);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &sign_body(&binding1, &key1, &data1, 0))
        .await;
    assert_eq!(status, StatusCode::OK, "initial sign failed: {value}");

    let manager = service.storage.credentials().await.unwrap();
    manager.disable(ak_id).await.unwrap();
    let data2 = login_data(session2, "alice", &key1, None);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &sign_body(&binding2, &key1, &data2, 0))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "AUTH_FAILED");
    manager.enable(ak_id).await.unwrap();
    let (status, _, _) = service.get_keys(&token).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = service
        .post_json("/api/agent/v1/sign", &token, &sign_body(&binding2, &key1, &data2, 0))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let rotated = manager.rotate(ak_id).await.unwrap();
    let new_token = rotated.expose_token().to_owned();
    let (status, _, _) = service.get_keys(&token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _, _) = service.get_keys(&new_token).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _, _) = service
        .post_json("/api/agent/v1/sign", &new_token, &sign_body(&binding2, &key1, &data2, 0))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let session3 = b"post-rotate-session";
    let binding3 = create_binding(&service, &new_token, &host, session3).await;
    let data3 = login_data(session3, "alice", &key2, None);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &new_token, &sign_body(&binding3, &key2, &data3, 0))
        .await;
    assert_eq!(status, StatusCode::OK, "post-rotate sign failed: {value}");

    let narrowed = CredentialPolicy {
        scopes: Scopes::SIGN,
        allowed_keys: AllowedKeys::Only([key1.id].into_iter().collect()),
        allowed_cidrs: Vec::new(),
        device_id: None,
        rate_limit: None,
        ..CredentialPolicy::default()
    };
    manager.update_policy(ak_id, narrowed).await.unwrap();
    let (status, _, _) = service
        .post_json("/api/agent/v1/sign", &new_token, &sign_body(&binding3, &key2, &data3, 0))
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let short = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id], Some(Expiry::ForSeconds(1)), &[])
        .await;
    let session_exp = b"short-lived-session";
    let binding_exp = create_binding(&service, &short, &host, session_exp).await;
    let data_exp = login_data(session_exp, "alice", &key1, None);
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &short,
            &sign_body(&binding_exp, &key1, &data_exp, 0),
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(value["error"]["code"], "AUTH_FAILED");

    let fresh = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id, key2.id], None, &[])
        .await;
    let session_del = b"deleted-key-session";
    let binding_del = create_binding(&service, &fresh, &host, session_del).await;
    let data_del = login_data(session_del, "alice", &key2, None);
    let vault = service.vault.clone();
    tokio::task::spawn_blocking(move || {
        vault.with_store(|store| store.delete_key(key2.id)).unwrap()
    })
    .await
    .unwrap();
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &fresh,
            &sign_body(&binding_del, &key2, &data_del, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let locked = TestService::start(false).await;
    let locked_token = locked
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key1.id], None, &[])
        .await;
    let (status, _, value) = locked.get_keys(&locked_token).await;
    assert_eq!(status.as_u16(), 423);
    assert_eq!(value["error"]["code"], "VAULT_LOCKED");
    let session_locked = b"locked-vault-session";
    let locked_binding = create_binding(&locked, &locked_token, &host, session_locked).await;
    let locked_data = login_data(session_locked, "alice", &key1, None);
    let (status, _, value) = locked
        .post_json(
            "/api/agent/v1/sign",
            &locked_token,
            &sign_body(&locked_binding, &key1, &locked_data, 0),
        )
        .await;
    assert_eq!(status.as_u16(), 423);
    assert_eq!(value["error"]["code"], "VAULT_LOCKED");
}

#[tokio::test]
async fn integration_t012_audit_logging_and_redaction() {
    let service = TestService::start(true).await;
    let key = service.add_key(KeyAlgorithm::Ed25519, Some("audit"), None).await;
    let other = service.add_key(KeyAlgorithm::Ed25519, Some("other"), None).await;
    let token = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key.id], None, &[])
        .await;
    let (ak_id, _) = client_credentials::parse_token(&token).unwrap();
    let client_id = service
        .storage
        .credentials()
        .await
        .unwrap()
        .get(ak_id)
        .await
        .unwrap()
        .unwrap()
        .client_id;
    let host = HostKey::new_ed25519(101);
    let session = b"audit-session";
    let binding = create_binding(&service, &token, &host, session).await;
    let data = login_data(session, "alice", &key, None);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &sign_body(&binding, &key, &data, 0))
        .await;
    assert_eq!(status, StatusCode::OK, "sign failed: {value}");
    assert_eq!(service.get_keys(&token).await.0, StatusCode::OK);

    let audit = service.storage.audit.get().unwrap();
    let sign_page = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::SignSucceeded),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(sign_page.entries.len(), 1);
    assert_eq!(sign_page.entries[0].actor, AuditActor::Client(client_id));
    assert_eq!(sign_page.entries[0].object, Some(AuditObject::Key(key.id)));
    assert!(sign_page.entries[0].source.is_some());
    let use_page = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::CredentialUse),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(use_page.entries.len() >= 3);
    assert!(use_page
        .entries
        .iter()
        .any(|entry| entry.object == Some(AuditObject::Credential(ak_id))));

    let log = service.storage.logs.get().unwrap();
    let now_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;
    let (rows, _) = log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 60_000,
                outcome: Some(LogOutcome::Success),
                client_id: Some(crate::logging::ClientId(client_id.0)),
                key_id: Some(crate::logging::KeyId(key.id.0)),
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: None,
            limit: 20,
            before: None,
        })
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].1.duration_ms.is_some());

    let (status, _, value) = service.get_keys("skv_ak_invalid").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let auth_denied = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::AuthenticationDenied),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(auth_denied
        .entries
        .iter()
        .any(|entry| entry.actor == AuditActor::Unknown));

    let session_denied = b"audit-denied-session";
    let binding_denied = create_binding(&service, &token, &host, session_denied).await;
    let denied_data = login_data(session_denied, "alice", &other, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding_denied, &other, &denied_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
    let authz_denied = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::AuthorizationDenied),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(!authz_denied.entries.is_empty());
    let (denied_rows, _) = log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 120_000,
                outcome: Some(LogOutcome::Denied),
                client_id: Some(crate::logging::ClientId(client_id.0)),
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: Some(crate::logging::ReasonCode::AccessDenied),
            limit: 20,
            before: None,
        })
        .await
        .unwrap();
    assert!(!denied_rows.is_empty());

    let audit_rows: Vec<(String, String, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT actor, action, object, source FROM skv_audit_events")
            .fetch_all(&service.storage.pool)
            .await
            .unwrap();
    for (actor, action, object, source) in audit_rows {
        for text in [Some(actor), Some(action), object, source].into_iter().flatten() {
            assert!(!text.contains(&token));
            assert!(!text.contains("Bearer"));
            assert!(!text.contains(PASSWORD));
        }
    }
    let log_rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT outcome, reason_code, source_ip FROM skv_diagnostic_log_v1",
    )
    .fetch_all(&service.storage.pool)
    .await
    .unwrap();
    for (outcome, reason, source) in log_rows {
        for text in [Some(outcome), reason, source].into_iter().flatten() {
            assert!(!text.contains(&token));
            assert!(!text.contains("Bearer"));
        }
    }

    sqlx::query(
        "CREATE TRIGGER fail_sign_audit BEFORE INSERT ON skv_audit_events
         WHEN NEW.action = 'sign_succeeded'
         BEGIN SELECT RAISE(ABORT, 'audit failure'); END",
    )
    .execute(&service.storage.pool)
    .await
    .unwrap();
    let session_fail = b"audit-failure-session";
    let binding_fail = create_binding(&service, &token, &host, session_fail).await;
    let data_fail = login_data(session_fail, "alice", &key, None);
    let fail_body = sign_body(&binding_fail, &key, &data_fail, 0);
    let (status, headers, value) = service
        .post_json("/api/agent/v1/sign", &token, &fail_body)
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(headers.get("cache-control").unwrap(), "no-store");
    assert_eq!(value["error"]["code"], "UNAVAILABLE");
    assert!(value.get("result").is_none());
    assert!(!value.to_string().contains(&token));
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &fail_body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "REPLAY");
}


#[tokio::test]
async fn integration_t013_unbound_denied_without_scope() {
    let service = TestService::start(true).await;
    let key = service
        .add_key(KeyAlgorithm::Ed25519, Some("unbound-denied"), None)
        .await;
    let token = service.issue(Scopes::SIGN, &[key.id], None, &[]).await;
    let data = login_data(b"unbound-denied-session", "alice", &key, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let log = service.storage.logs.get().unwrap();
    let (rows, _) = log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 60_000,
                outcome: Some(LogOutcome::Denied),
                client_id: None,
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: Some(LogReasonCode::AccessDenied),
            limit: 20,
            before: None,
        })
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].1.signing_mode, Some(SigningMode::Unbound));

    let audit = service.storage.audit.get().unwrap();
    let succeeded = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::SignSucceeded),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(succeeded.entries.is_empty());
    let denied = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::AuthorizationDenied),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(!denied.entries.is_empty());

    let locked = TestService::start(false).await;
    let locked_token = locked.issue(Scopes::SIGN, &[key.id], None, &[]).await;
    let (status, _, value) = locked
        .post_json(
            "/api/agent/v1/sign",
            &locked_token,
            &unbound_sign_body(&key, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");
}

#[tokio::test]
async fn integration_t014_unbound_sign_authorization_and_validation() {
    let service = TestService::start(true).await;
    let key_ed = service
        .add_key(KeyAlgorithm::Ed25519, Some("unbound-ed"), None)
        .await;
    let key_p256 = service
        .add_key(KeyAlgorithm::EcdsaP256, Some("unbound-p256"), None)
        .await;
    let expired = service
        .add_key(KeyAlgorithm::Ed25519, Some("unbound-expired"), Some(1))
        .await;
    let token = service
        .issue(
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND),
            &[key_ed.id, key_p256.id, expired.id],
            None,
            &[],
        )
        .await;

    let data = login_data(b"unbound-ed-session", "alice", &key_ed, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_ed, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unbound ed failed: {value}");
    assert!(verify_ed25519(
        &key_ed,
        &data,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));

    let host = HostKey::new_ed25519(91);
    let hostbound = login_data(
        b"unbound-p256-session",
        "bob",
        &key_p256,
        Some(&host.blob()),
    );
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_p256, &hostbound, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unbound hostbound failed: {value}");
    assert!(verify_p256(
        &key_p256,
        &hostbound,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));

    let mut trailing = data.clone();
    trailing.push(0);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_ed, &trailing, 0),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_ed, &data, 1),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_p256, &data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let empty_session = login_data(b"", "eve", &key_ed, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_ed, &empty_session, 0),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let invalid_host = login_data(b"unbound-bad-host", "frank", &key_ed, Some(b"not-a-key"));
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key_ed, &invalid_host, 0),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let null_binding = json!({
        "binding_id": null,
        "public_key_blob": b64(&key_ed.public_key),
        "data": b64(&data),
        "flags": 0,
    });
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &null_binding)
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(value["error"]["code"], "INVALID_REQUEST");

    let narrow = service
        .issue(
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND),
            &[key_ed.id],
            None,
            &[],
        )
        .await;
    let p256_data = login_data(b"unbound-p256-narrow", "carol", &key_p256, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &narrow,
            &unbound_sign_body(&key_p256, &p256_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let expired_data = login_data(b"unbound-expired-session", "dave", &expired, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&expired, &expired_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let log = service.storage.logs.get().unwrap();
    let (rows, _) = log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 60_000,
                outcome: None,
                client_id: None,
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: None,
            limit: 100,
            before: None,
        })
        .await
        .unwrap();
    assert_eq!(rows.len(), 5);
    assert!(rows.iter().all(|(_, entry)| entry.signing_mode == Some(SigningMode::Unbound)));
    assert_eq!(
        rows.iter()
            .filter(|(_, entry)| entry.outcome == LogOutcome::Success)
            .count(),
        2
    );
    assert_eq!(
        rows.iter()
            .filter(|(_, entry)| entry.outcome == LogOutcome::Denied)
            .count(),
        3
    );
    let bad_runtime = LogEntry {
        occurred_at_ms: 1,
        event_kind: EventKind::Runtime,
        outcome: LogOutcome::Error,
        client_id: None,
        source_ip: None,
        key_id: None,
        duration_ms: None,
        reason_code: Some(LogReasonCode::ServiceFailure),
        signing_mode: Some(SigningMode::Bound),
    };
    assert!(log.add_log(bad_runtime).await.is_err());
    let invalid_success_reason = LogEntry {
        occurred_at_ms: 1,
        event_kind: EventKind::SignRequest,
        outcome: LogOutcome::Success,
        client_id: None,
        source_ip: None,
        key_id: None,
        duration_ms: None,
        reason_code: Some(LogReasonCode::AccessDenied),
        signing_mode: None,
    };
    assert!(log.add_log(invalid_success_reason).await.is_err());

    let audit = service.storage.audit.get().unwrap();
    let succeeded = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::SignSucceeded),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(succeeded.entries.len() >= 2);
    let actions: Vec<String> = sqlx::query_scalar("SELECT DISTINCT action FROM skv_audit_events")
        .fetch_all(&service.storage.pool)
        .await
        .unwrap();
    assert!(actions
        .iter()
        .all(|action| !action.starts_with("sign_unbound")));

    let locked = TestService::start(false).await;
    let locked_token = locked
        .issue(
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND),
            &[key_ed.id],
            None,
            &[],
        )
        .await;
    let (status, _, value) = locked
        .post_json(
            "/api/agent/v1/sign",
            &locked_token,
            &unbound_sign_body(&key_ed, &data, 0),
        )
        .await;
    assert_eq!(status.as_u16(), 423);
    assert_eq!(value["error"]["code"], "VAULT_LOCKED");
    let locked_log = locked.storage.logs.get().unwrap();
    let (locked_rows, _) = locked_log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 120_000,
                outcome: None,
                client_id: None,
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: None,
            limit: 100,
            before: None,
        })
        .await
        .unwrap();
    assert_eq!(locked_rows.len(), 1);
    assert_eq!(locked_rows[0].1.outcome, LogOutcome::Error);
    assert_eq!(
        locked_rows[0].1.reason_code,
        Some(LogReasonCode::VaultUninitialized)
    );
    assert_eq!(
        locked_rows[0].1.signing_mode,
        Some(SigningMode::Unbound)
    );
    let locked_audit = locked.storage.audit.get().unwrap();
    let locked_succeeded = locked_audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::SignSucceeded),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(locked_succeeded.entries.is_empty());
}

#[tokio::test]
async fn integration_t015_bound_regression_with_sign_unbound_credential() {
    let service = TestService::start(true).await;
    let key = service
        .add_key(KeyAlgorithm::Ed25519, Some("bound-regression"), None)
        .await;
    let token = service
        .issue(
            Scopes::SIGN
                .union(Scopes::SIGN_UNBOUND)
                .union(Scopes::LIST_KEYS),
            &[key.id],
            None,
            &[],
        )
        .await;
    let host = HostKey::new_ed25519(121);
    let session = b"bound-regression-session";
    let binding = create_binding(&service, &token, &host, session).await;
    let data = login_data(session, "alice", &key, None);
    let body = sign_body(&binding, &key, &data, 0);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &body)
        .await;
    assert_eq!(status, StatusCode::OK, "bound sign failed: {value}");
    assert!(verify_ed25519(
        &key,
        &data,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));
    let parallel_a = login_data(session, "carol", &key, None);
    let parallel_b = login_data(session, "dave", &key, None);
    let parallel_body_a = sign_body(&binding, &key, &parallel_a, 0);
    let parallel_body_b = sign_body(&binding, &key, &parallel_b, 0);
    let (result_a, result_b) = tokio::join!(
        service.post_json("/api/agent/v1/sign", &token, &parallel_body_a),
        service.post_json("/api/agent/v1/sign", &token, &parallel_body_b),
    );
    assert_eq!(result_a.0, StatusCode::OK, "parallel A failed: {}", result_a.2);
    assert_eq!(result_b.0, StatusCode::OK, "parallel B failed: {}", result_b.2);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &token, &body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "REPLAY");

    let forwarding = host.sign(b"forward-session");
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/bindings",
            &token,
            &bind_body(&host, b"forward-session", &forwarding, true),
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let other = service
        .issue(
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND),
            &[key.id],
            None,
            &[],
        )
        .await;
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &other, &body)
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let duplicate_session = b"bound-duplicate-session";
    let duplicate_binding = create_binding(&service, &token, &host, duplicate_session).await;
    let duplicate_data = login_data(duplicate_session, "grace", &key, None);
    let duplicate_body = sign_body(&duplicate_binding, &key, &duplicate_data, 0);
    let (first, second) = tokio::join!(
        service.post_json("/api/agent/v1/sign", &token, &duplicate_body),
        service.post_json("/api/agent/v1/sign", &token, &duplicate_body),
    );
    let mut duplicate_statuses = [first.0, second.0];
    duplicate_statuses.sort();
    assert_eq!(duplicate_statuses, [StatusCode::OK, StatusCode::CONFLICT]);
    let duplicate_success = if first.0 == StatusCode::OK { &first } else { &second };
    let duplicate_conflict = if first.0 == StatusCode::CONFLICT { &first } else { &second };
    assert!(verify_ed25519(
        &key,
        &duplicate_data,
        &decode_blob_value(&duplicate_success.2["result"]["signature_blob"])
    ));
    assert_eq!(duplicate_conflict.2["error"]["code"], "REPLAY");

    let plain = service
        .issue(Scopes::SIGN.union(Scopes::LIST_KEYS), &[key.id], None, &[])
        .await;
    let plain_session = b"bound-plain-session";
    let plain_binding = create_binding(&service, &plain, &host, plain_session).await;
    let plain_data = login_data(plain_session, "erin", &key, None);
    let plain_body = sign_body(&plain_binding, &key, &plain_data, 0);
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &plain, &plain_body)
        .await;
    assert_eq!(status, StatusCode::OK, "plain bound sign failed: {value}");
    let (status, _, value) = service
        .post_json("/api/agent/v1/sign", &plain, &plain_body)
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "REPLAY");

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let log = service.storage.logs.get().unwrap();
    let (rows, _) = log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 60_000,
                outcome: None,
                client_id: None,
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: None,
            limit: 100,
            before: None,
        })
        .await
        .unwrap();
    assert!(!rows.is_empty());
    assert!(rows.iter().all(|(_, entry)| entry.signing_mode == Some(SigningMode::Bound)));

    let audit = service.storage.audit.get().unwrap();
    let succeeded = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::SignSucceeded),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(succeeded.entries.len(), 5);
    let denied = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::AuthorizationDenied),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(!denied.entries.is_empty());
    let actions: Vec<String> = sqlx::query_scalar("SELECT DISTINCT action FROM skv_audit_events")
        .fetch_all(&service.storage.pool)
        .await
        .unwrap();
    assert!(actions
        .iter()
        .all(|action| !action.starts_with("sign_unbound")));
}

#[tokio::test]
async fn integration_t016_signing_log_mode_api_csv_and_console() {
    let service = TestService::start(true).await;
    let key = service
        .add_key(KeyAlgorithm::Ed25519, Some("sign-log-mode"), None)
        .await;
    let token = service
        .issue(
            Scopes::SIGN
                .union(Scopes::SIGN_UNBOUND)
                .union(Scopes::LIST_KEYS),
            &[key.id],
            None,
            &[],
        )
        .await;
    let host = HostKey::new_ed25519(131);
    let session = b"sign-log-mode-session";
    let binding = create_binding(&service, &token, &host, session).await;
    let bound_data = login_data(session, "alice", &key, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &sign_body(&binding, &key, &bound_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "bound sign failed: {value}");
    let unbound_data = login_data(b"sign-log-mode-unbound", "bob", &key, None);
    let (status, _, value) = service
        .post_json(
            "/api/agent/v1/sign",
            &token,
            &unbound_sign_body(&key, &unbound_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "unbound sign failed: {value}");

    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_millis() as i64;
    let admin = service.admin_token().await;
    let auth = format!("Bearer {admin}");
    let query = format!("/api/admin/v1/sign-logs?from_ms=0&to_ms={}", now_ms + 60_000);
    let (status, _, page) = service
        .request(
            reqwest::Method::GET,
            &query,
            &[("authorization", auth.as_str())],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "sign log page failed: {page}");
    let entries = page["entries"].as_array().unwrap();
    let modes: Vec<&str> = entries
        .iter()
        .filter_map(|entry| entry["signing_mode"].as_str())
        .collect();
    assert!(modes.contains(&"bound"));
    assert!(modes.contains(&"unbound"));
    let first_id = entries[0]["log_id"].as_i64().unwrap();
    let (status, _, detail) = service
        .request(
            reqwest::Method::GET,
            &format!("/api/admin/v1/sign-logs/{first_id}"),
            &[("authorization", auth.as_str())],
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(detail, entries[0]);

    let log = service.storage.logs.get().unwrap();
    let mut csv = Vec::new();
    log.export_csv(
        LogFilter {
            from_ms: 0,
            to_ms: now_ms + 60_000,
            outcome: None,
            client_id: None,
            key_id: None,
        },
        &mut csv,
    )
    .await
    .unwrap();
    let csv = String::from_utf8(csv).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert_eq!(lines[0].split(',').last(), Some("signing_mode"));
    assert!(lines.iter().skip(1).any(|line| line.ends_with(",bound")));
    assert!(lines.iter().skip(1).any(|line| line.ends_with(",unbound")));

    let session_log = LogEntry {
        occurred_at_ms: 1,
        event_kind: crate::logging::EventKind::Runtime,
        outcome: LogOutcome::Error,
        client_id: None,
        source_ip: None,
        key_id: None,
        duration_ms: None,
        reason_code: Some(LogReasonCode::ServiceFailure),
        signing_mode: None,
    };
    log.add_log(session_log).await.unwrap();
    let runtime_mode: Option<Option<String>> = sqlx::query_scalar(
        "SELECT signing_mode FROM skv_diagnostic_log_v1 WHERE event_kind = 'runtime'",
    )
    .fetch_optional(&service.storage.pool)
    .await
    .unwrap();
    assert_eq!(runtime_mode, Some(None));

    let reports = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/console/reports.js"
    ))
    .unwrap();
    assert!(reports.contains("const signingModes = { bound: '绑定', unbound: '未绑定' };"));
    assert!(reports.contains("signingModes[row.signing_mode]"));
}

#[tokio::test]
async fn dv_t007_managed_rsa_authorization_and_audit() {
    async fn rejected(service: &TestService, token: &str, body: &Value, expected: StatusCode) {
        let (status, _, value) = service.post_json(SIGN_ROUTE, token, body).await;
        assert_eq!(status, expected);
        assert!(value.get("result").is_none());
        assert!(!value.to_string().contains(token));
        assert!(!value.to_string().contains("PRIVATE KEY"));
    }

    let service = TestService::start(true).await;
    let key = service.add_key(KeyAlgorithm::Rsa, Some("rsa-user"), None).await;
    let expired = service.add_key(KeyAlgorithm::Rsa, None, Some(1)).await;
    let scopes = Scopes::SIGN.union(Scopes::SIGN_UNBOUND);
    let token = service.issue(scopes, &[key.id, expired.id], None, &[]).await;
    let host = HostKey::new_ed25519(88);
    let session = b"rsa-synthetic-session";
    let binding = create_binding(&service, &token, &host, session).await;
    let bound_data = login_data_with_algorithm(session, "test", &key, Some(&host.blob()), "rsa-sha2-256");
    let bound = sign_body(&binding, &key, &bound_data, 2);
    let data = login_data_with_algorithm(b"rsa-unbound", "test", &key, None, "rsa-sha2-512");
    let unbound = unbound_sign_body(&key, &data, 4);

    let mut fields = TestCursor::new(&key.public_key);
    assert_eq!(fields.string().unwrap(), b"ssh-rsa");
    let e = rsa::BoxedUint::from_be_slice_vartime(fields.string().unwrap());
    let n = rsa::BoxedUint::from_be_slice_vartime(&fields.string().unwrap()[1..]);
    assert!(fields.finish());
    let public = rsa::PublicKey::new(n, e).unwrap();
    for (request, message, name) in [
        (&bound, &bound_data, "rsa-sha2-256"),
        (&unbound, &data, "rsa-sha2-512"),
    ] {
        let (status, _, value) = service.post_json(SIGN_ROUTE, &token, request).await;
        assert_eq!(status, StatusCode::OK);
        assert!(!value.to_string().contains("PRIVATE KEY"));
        let response = decode_blob_value(&value["result"]["signature_blob"]);
        let mut signature = TestCursor::new(&response);
        assert_eq!(signature.string().unwrap(), name.as_bytes());
        let raw = signature.string().unwrap();
        assert_eq!(raw.len(), 384);
        assert!(signature.finish());
        if name == "rsa-sha2-256" {
            public.pkcs1v15_verify::<rsa::sha2::Sha256>(message, raw).unwrap();
        } else {
            public.pkcs1v15_verify::<rsa::sha2::Sha512>(message, raw).unwrap();
        }
    }

    rejected(&service, &token, &bound, StatusCode::CONFLICT).await;
    let bad_binding = sign_body(&b64(&[55; 32]), &key, &data, 4);
    rejected(&service, &token, &bad_binding, StatusCode::FORBIDDEN).await;
    for flags in [0, 1, 6, 8] {
        let invalid = unbound_sign_body(&key, &data, flags);
        rejected(&service, &token, &invalid, StatusCode::BAD_REQUEST).await;
    }
    let mismatch = unbound_sign_body(&key, &data, 2);
    rejected(&service, &token, &mismatch, StatusCode::FORBIDDEN).await;
    let sha1 = login_data(b"rsa-sha1", "test", &key, None);
    let downgrade = unbound_sign_body(&key, &sha1, 2);
    rejected(&service, &token, &downgrade, StatusCode::FORBIDDEN).await;
    let limited = service.issue(Scopes::SIGN, &[key.id], None, &[]).await;
    rejected(&service, &limited, &unbound, StatusCode::FORBIDDEN).await;
    let wrong = service.issue(scopes, &[expired.id], None, &[]).await;
    rejected(&service, &wrong, &unbound, StatusCode::FORBIDDEN).await;
    let expired_data = login_data_with_algorithm(b"expired", "test", &expired, None, "rsa-sha2-512");
    let expired_body = unbound_sign_body(&expired, &expired_data, 4);
    rejected(&service, &token, &expired_body, StatusCode::FORBIDDEN).await;

    let locked = TestService::start(false).await;
    let locked_token = locked.issue(scopes, &[key.id], None, &[]).await;
    rejected(&locked, &locked_token, &unbound, StatusCode::LOCKED).await;
    service.vault.with_store(|store| store.delete_key(key.id)).unwrap();
    rejected(&service, &token, &unbound, StatusCode::FORBIDDEN).await;

    let query = |action| AuditQuery { actor: None, action: Some(action), before_seq: None, limit: 50 };
    let audit = service.storage.audit.get().unwrap();
    let succeeded = audit.query(query(AuditAction::SignSucceeded)).await.unwrap();
    assert_eq!(succeeded.entries.len(), 2);
    assert!(succeeded.entries.iter().all(|row| row.object == Some(AuditObject::Key(key.id))));
    let denied = audit.query(query(AuditAction::AuthorizationDenied)).await.unwrap();
    assert_eq!(denied.entries.len(), 8);
    assert!(denied.entries.iter().any(|row| row.object == Some(AuditObject::Key(expired.id))));
    assert!(locked.storage.audit.get().unwrap().query(query(AuditAction::SignSucceeded))
        .await.unwrap().entries.is_empty());

    let (rows, _) = service.storage.logs.get().unwrap().query_sign_logs(SignQuery {
        filter: LogFilter {
            from_ms: 0, to_ms: (now_secs() as i64 + 60) * 1000,
            outcome: None, client_id: None, key_id: None,
        },
        source_ip: None, reason_code: None, limit: 50, before: None,
    }).await.unwrap();
    for mode in [SigningMode::Bound, SigningMode::Unbound] {
        let count = |outcome| rows.iter().filter(|(_, row)| {
            row.signing_mode == Some(mode) && row.outcome == outcome
        }).count();
        assert_eq!(count(LogOutcome::Success), 1);
        assert_eq!(count(LogOutcome::Denied), if mode == SigningMode::Bound { 2 } else { 6 });
    }
    let records: Vec<String> = sqlx::query_scalar(
        "SELECT actor || action || coalesce(object, '') || coalesce(source, '') FROM skv_audit_events
         UNION ALL SELECT outcome || coalesce(reason_code, '') || coalesce(source_ip, '')
         FROM skv_diagnostic_log_v1",
    ).fetch_all(&service.storage.pool).await.unwrap();
    for row in records {
        for secret in [&token[..], &binding, &b64(&data), "PRIVATE KEY", "synthetic agent vault"] {
            assert!(!row.contains(secret));
        }
    }
}


fn synthetic_vault_reason_key(seed: u8, id: u8) -> KeyInfo {
    let signing = Ed25519SigningKey::from_bytes(&[seed; 32]);
    let mut public_key = Vec::new();
    ssh_string(&mut public_key, b"ssh-ed25519");
    ssh_string(&mut public_key, signing.verifying_key().as_bytes());
    KeyInfo {
        id: KeyId([id; 16]),
        algorithm: KeyAlgorithm::Ed25519,
        public_key,
        fingerprint: String::new(),
        alias: "vault-reason".into(),
        comment: None,
        purpose: None,
        created: 0,
        expires: None,
    }
}

#[tokio::test]
async fn integration_t017_sign_vault_unlock_reasons() {
    for locked in [false, true] {
        let service = TestService::start(false).await;
        if locked {
            service.make_vault_locked().await;
        }
        let reason = if locked {
            LogReasonCode::VaultLocked
        } else {
            LogReasonCode::VaultUninitialized
        };
        let key = synthetic_vault_reason_key(
            if locked { 61 } else { 60 },
            if locked { 2 } else { 1 },
        );
        let token = service
            .issue(
                Scopes::SIGN.union(Scopes::SIGN_UNBOUND).union(Scopes::LIST_KEYS),
                &[key.id],
                None,
                &[],
            )
            .await;
        let host = HostKey::new_ed25519(if locked { 71 } else { 70 });
        let bound_session = if locked {
            b"locked-bound-sign".as_slice()
        } else {
            b"uninit-bound-sign".as_slice()
        };
        let binding = create_binding(&service, &token, &host, bound_session).await;
        let bound_data = login_data(bound_session, "alice", &key, None);
        let (status, _, value) = service
            .post_json(
                SIGN_ROUTE,
                &token,
                &sign_body(&binding, &key, &bound_data, 0),
            )
            .await;
        assert_eq!(status.as_u16(), 423, "locked={locked}: {value}");
        assert_eq!(value["error"]["code"], "VAULT_LOCKED");
        assert!(value.get("result").is_none());

        let unbound_data = login_data(
            if locked {
                b"locked-unbound-sign".as_slice()
            } else {
                b"uninit-unbound-sign".as_slice()
            },
            "alice",
            &key,
            None,
        );
        let (status, _, value) = service
            .post_json(SIGN_ROUTE, &token, &unbound_sign_body(&key, &unbound_data, 0))
            .await;
        assert_eq!(status.as_u16(), 423, "locked={locked}: {value}");
        assert_eq!(value["error"]["code"], "VAULT_LOCKED");
        assert!(value.get("result").is_none());

        let log = service.storage.logs.get().unwrap();
        let (_, now_ms) = now().unwrap();
        let (rows, _) = log
            .query_sign_logs(SignQuery {
                filter: LogFilter {
                    from_ms: 0,
                    to_ms: now_ms + 60_000,
                    outcome: Some(LogOutcome::Error),
                    client_id: None,
                    key_id: None,
                },
                source_ip: Some(Ipv4Addr::LOCALHOST.into()),
                reason_code: Some(reason),
                limit: 20,
                before: None,
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 2, "locked={locked}");
        let mut saw_bound = false;
        let mut saw_unbound = false;
        for (_, entry) in &rows {
            assert_eq!(entry.event_kind, EventKind::SignRequest);
            assert_eq!(entry.outcome, LogOutcome::Error);
            assert_eq!(entry.reason_code, Some(reason));
            assert!(entry.client_id.is_some());
            assert!(entry.source_ip.is_some());
            assert!(entry.duration_ms.is_some());
            assert!(entry.key_id.is_none());
            match entry.signing_mode {
                Some(SigningMode::Bound) => saw_bound = true,
                Some(SigningMode::Unbound) => saw_unbound = true,
                other => panic!("unexpected signing mode: {other:?}"),
            }
        }
        assert!(saw_bound && saw_unbound, "locked={locked}");

        let audit = service.storage.audit.get().unwrap();
        for action in [AuditAction::SignFailed, AuditAction::AuthorizationDenied] {
            let page = audit
                .query(AuditQuery {
                    actor: None,
                    action: Some(action),
                    before_seq: None,
                    limit: 50,
                })
                .await
                .unwrap();
            assert!(page.entries.is_empty(), "locked={locked} action={action:?}");
        }
        let credential_use = audit
            .query(AuditQuery {
                actor: None,
                action: Some(AuditAction::CredentialUse),
                before_seq: None,
                limit: 50,
            })
            .await
            .unwrap();
        assert!(credential_use.entries.len() >= 3, "locked={locked}");
    }
}

#[tokio::test]
async fn integration_t018_keys_vault_unlock_reasons() {
    for locked in [false, true] {
        let service = TestService::start(false).await;
        if locked {
            service.make_vault_locked().await;
        }
        let reason = if locked {
            LogReasonCode::VaultLocked
        } else {
            LogReasonCode::VaultUninitialized
        };
        let token = service
            .issue(
                Scopes::SIGN.union(Scopes::LIST_KEYS),
                &[KeyId([if locked { 4 } else { 3 }; 16])],
                None,
                &[],
            )
            .await;
        let (status, headers, value) = service.get_keys(&token).await;
        assert_eq!(status.as_u16(), 423, "locked={locked}: {value}");
        assert_eq!(value["error"]["code"], "VAULT_LOCKED");
        assert_eq!(headers.get("cache-control").unwrap(), "no-store");

        let log = service.storage.logs.get().unwrap();
        let (_, now_ms) = now().unwrap();
        let (rows, _) = log
            .query_sign_logs(SignQuery {
                filter: LogFilter {
                    from_ms: 0,
                    to_ms: now_ms + 60_000,
                    outcome: Some(LogOutcome::Error),
                    client_id: None,
                    key_id: None,
                },
                source_ip: Some(Ipv4Addr::LOCALHOST.into()),
                reason_code: Some(reason),
                limit: 20,
                before: None,
            })
            .await
            .unwrap();
        assert_eq!(rows.len(), 1, "locked={locked}");
        let (_, entry) = &rows[0];
        assert_eq!(entry.event_kind, EventKind::SignRequest);
        assert_eq!(entry.outcome, LogOutcome::Error);
        assert_eq!(entry.reason_code, Some(reason));
        assert_eq!(entry.signing_mode, None);
        assert!(entry.client_id.is_some());
        assert!(entry.key_id.is_none());
        assert!(entry.source_ip.is_some());
        assert!(entry.duration_ms.is_some());

        let audit = service.storage.audit.get().unwrap();
        for action in [AuditAction::SignFailed, AuditAction::AuthorizationDenied] {
            let page = audit
                .query(AuditQuery {
                    actor: None,
                    action: Some(action),
                    before_seq: None,
                    limit: 50,
                })
                .await
                .unwrap();
            assert!(page.entries.is_empty(), "locked={locked} action={action:?}");
        }
        let credential_use = audit
            .query(AuditQuery {
                actor: None,
                action: Some(AuditAction::CredentialUse),
                before_seq: None,
                limit: 50,
            })
            .await
            .unwrap();
        assert_eq!(credential_use.entries.len(), 1, "locked={locked}");
    }
}

#[tokio::test]
async fn integration_t019_sign_and_keys_logging_regression() {
    let service = TestService::start(true).await;
    let key = service
        .add_key(KeyAlgorithm::Ed25519, Some("regression"), None)
        .await;
    let token = service
        .issue(
            Scopes::SIGN.union(Scopes::LIST_KEYS),
            &[key.id],
            None,
            &[],
        )
        .await;
    let (status, _, value) = service.get_keys(&token).await;
    assert_eq!(status, StatusCode::OK, "keys failed: {value}");
    assert_eq!(value["result"]["keys"].as_array().unwrap().len(), 1);

    let host = HostKey::new_ed25519(81);
    let session = b"regression-sign-session";
    let binding = create_binding(&service, &token, &host, session).await;
    let data = login_data(session, "alice", &key, None);
    let body = sign_body(&binding, &key, &data, 0);
    let (status, _, value) = service.post_json(SIGN_ROUTE, &token, &body).await;
    assert_eq!(status, StatusCode::OK, "sign failed: {value}");
    assert!(verify_ed25519(
        &key,
        &data,
        &decode_blob_value(&value["result"]["signature_blob"])
    ));
    let (status, _, value) = service.post_json(SIGN_ROUTE, &token, &body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(value["error"]["code"], "REPLAY");

    let limited = service
        .issue(Scopes::SIGN, &[key.id], None, &[])
        .await;
    let (status, _, value) = service.get_keys(&limited).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(value["error"]["code"], "DENIED");

    let log = service.storage.logs.get().unwrap();
    let (_, now_ms) = now().unwrap();
    let (rows, _) = log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 60_000,
                outcome: None,
                client_id: None,
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: None,
            limit: 50,
            before: None,
        })
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|(_, entry)| entry.signing_mode == Some(SigningMode::Bound)));
    assert!(rows.iter().any(|(_, entry)| {
        entry.outcome == LogOutcome::Success && entry.reason_code.is_none()
    }));
    assert!(rows.iter().any(|(_, entry)| {
        entry.outcome == LogOutcome::Denied
            && entry.reason_code == Some(LogReasonCode::AccessDenied)
    }));
    assert!(rows.iter().all(|(_, entry)| {
        !matches!(
            entry.reason_code,
            Some(LogReasonCode::VaultLocked | LogReasonCode::VaultUninitialized)
        )
    }));

    let audit = service.storage.audit.get().unwrap();
    let succeeded = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::SignSucceeded),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert_eq!(succeeded.entries.len(), 1);
    let denied = audit
        .query(AuditQuery {
            actor: None,
            action: Some(AuditAction::AuthorizationDenied),
            before_seq: None,
            limit: 50,
        })
        .await
        .unwrap();
    assert!(denied.entries.len() >= 2);

    let broken = TestService::start_poisoned_vault().await;
    let broken_key = synthetic_vault_reason_key(82, 5);
    let broken_token = broken
        .issue(
            Scopes::SIGN.union(Scopes::SIGN_UNBOUND),
            &[broken_key.id],
            None,
            &[],
        )
        .await;
    let broken_data = login_data(b"poisoned-vault-session", "alice", &broken_key, None);
    let (status, _, value) = broken
        .post_json(
            SIGN_ROUTE,
            &broken_token,
            &unbound_sign_body(&broken_key, &broken_data, 0),
        )
        .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(value["error"]["code"], "UNAVAILABLE");
    assert!(value.get("result").is_none());
    let broken_log = broken.storage.logs.get().unwrap();
    let (broken_rows, _) = broken_log
        .query_sign_logs(SignQuery {
            filter: LogFilter {
                from_ms: 0,
                to_ms: now_ms + 60_000,
                outcome: Some(LogOutcome::Error),
                client_id: None,
                key_id: None,
            },
            source_ip: Some(Ipv4Addr::LOCALHOST.into()),
            reason_code: Some(LogReasonCode::ServiceFailure),
            limit: 20,
            before: None,
        })
        .await
        .unwrap();
    assert_eq!(broken_rows.len(), 1);
    assert_eq!(broken_rows[0].1.outcome, LogOutcome::Error);
    assert_eq!(
        broken_rows[0].1.reason_code,
        Some(LogReasonCode::ServiceFailure)
    );
    assert_eq!(broken_rows[0].1.signing_mode, Some(SigningMode::Unbound));
    let broken_audit = broken.storage.audit.get().unwrap();
    for action in [AuditAction::SignFailed, AuditAction::AuthorizationDenied] {
        let page = broken_audit
            .query(AuditQuery {
                actor: None,
                action: Some(action),
                before_seq: None,
                limit: 50,
            })
            .await
            .unwrap();
        assert!(page.entries.is_empty(), "action={action:?}");
    }
}

#[test]
fn multi_user_binding_limit() {
    let grant = GrantKey {
        ak_id: AkId([1; 16]), client_id: ClientId([2; 16]), revision: 1, expires_at: None,
    };
    let store = BindingStore::new();
    for n in 0..4096u32 {
        store.create(&grant, n.to_be_bytes().to_vec(), vec![9], 1000).unwrap();
    }
    assert!(matches!(store.create(&grant, vec![7], vec![9], 1000), Err(BindingError::Unavailable)));
    let other = BindingStore::new();
    assert!(other.create(&grant, vec![7], vec![9], 1000).is_ok());
    assert!(store.create(&grant, vec![7], vec![9], 1300).is_ok());
}
