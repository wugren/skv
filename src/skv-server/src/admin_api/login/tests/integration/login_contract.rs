use super::*;
use super::{b64url, login_body};
use sfo_account::AccountErrorCode;

use crate::audit::{AuditAction, AuditQuery};
use http::header::CONTENT_TYPE;
use serde_json::Value;

#[tokio::test]
async fn t016_login_api_contract() {
    let dir = Arc::new(tempfile::tempdir().unwrap());
    let service = Service::start_in(dir, 5, true, false).await;
    let pair = service.login(true).await;
    let session = access(&pair).to_owned();
    let refresh_token = pair["refresh_session"].as_str().unwrap().to_owned();

    // Account query with the issued access token.
    let info: Value = service
        .client
        .get(format!("{}/account/get_account_info", service.url))
        .bearer_auth(&session)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(info["err"], 0, "{info}");
    assert_eq!(info["result"]["subject"], "admin");
    assert!(!info.to_string().contains(PASSWORD));
    assert!(!info.to_string().contains(&refresh_token));

    // Refresh keeps the refresh token and returns a verifiable signature field.
    let refreshed: Value = service
        .client
        .post(format!("{}/account/refresh_session", service.url))
        .bearer_auth(&refresh_token)
        .header("X-SKV-Refresh-Nonce", b64url(&[3u8; 32]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(refreshed["err"], 0, "{refreshed}");
    assert!(refreshed["result"]["session"].is_string());
    assert!(refreshed["result"]["refresh_signature"].is_string());
    assert!(!refreshed.to_string().contains(&session));

    // Attempt 2: wrong credentials fail without tokens.
    let wrong = service.login(false).await;
    assert!(wrong.is_null());

    // Attempt 3: malformed body fails without tokens.
    let malformed: Value = service
        .post()
        .header(CONTENT_TYPE, "application/json")
        .body("{")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(malformed["err"], Into::<u16>::into(AccountErrorCode::InvalidParam) as u64);
    assert!(malformed["result"].is_null());

    // Attempt 4: the exact 64 KiB body limit remains valid.
    let timestamp = service.next_login_timestamp();
    let mut body = serde_json::to_vec(&login_body(USER, PASSWORD, timestamp, &[66; 32])).unwrap();
    body.resize(64 * 1024, b' ');
    let at_limit: Value = service
        .post()
        .header(CONTENT_TYPE, "application/json")
        .body(body.clone())
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(at_limit["err"], 0, "{at_limit}");
    let second_session = at_limit["result"]["session"].as_str().unwrap().to_owned();
    let second_refresh = at_limit["result"]["refresh_session"].as_str().unwrap().to_owned();
    assert!(!at_limit.to_string().contains(PASSWORD));

    // Attempt 5: one byte over the 64 KiB limit is rejected by the body bound.
    body.push(b' ');
    let too_large: Value = service
        .post()
        .header(CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(too_large["err"], Into::<u16>::into(AccountErrorCode::InvalidParam) as u64);
    assert!(too_large["result"].is_null());

    // Attempt 6: the fifth request consumed the limit of five.
    let timestamp = service.next_login_timestamp();
    let limited: Value = service
        .post()
        .json(&login_body(USER, PASSWORD, timestamp, &[67; 32]))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        limited["err"],
        Into::<u16>::into(AccountErrorCode::TooManyRequests) as u64
    );
    assert!(limited["result"].is_null());

    // Login audit preserves outcome, actor and object contracts without secrets.
    let audit = service.storage.audit.get().unwrap().clone();
    let page = audit
        .query(AuditQuery {
            actor: None,
            action: None,
            before_seq: None,
            limit: 200,
        })
        .await
        .unwrap();
    let succeeded = page
        .entries
        .iter()
        .filter(|entry| entry.action == AuditAction::AdminLogin)
        .count();
    let failed = page
        .entries
        .iter()
        .filter(|entry| entry.action == AuditAction::AdminLoginFailed)
        .count();
    assert_eq!(succeeded, 2, "{page:?}");
    assert_eq!(failed, 4, "{page:?}");
    let text = format!("{page:?}");
    assert!(text.contains("ManagementAccount"));
    for secret in [
        PASSWORD,
        session.as_str(),
        refresh_token.as_str(),
        second_session.as_str(),
        second_refresh.as_str(),
        "wrong-example",
    ] {
        assert!(!text.contains(secret), "audit leaked a sensitive value");
    }
}
