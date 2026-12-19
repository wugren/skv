use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::{Value, json};
use skv_server::account::{
    FramePart, b64url_encode, framed, hkdf_sha256, hmac_sha256, sha256,
};
use std::io::Write;
use std::process::{Command, Stdio};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[test]
fn t008_webcrypto_and_rust_fixed_vectors() {
    let proof_secret = SigningKey::from_slice(&[0x22; 32]).unwrap();
    let proof_public: [u8; 65] = proof_secret
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    assert_eq!(
        hex(&proof_public),
        "04d65a93977caa3d1b081852ff57a79e465f1660577304baead505dd3a48589cf350185e895372df6221ea3a137557e473fddb6755f05bd507c3c533fce9c91285"
    );

    let password = "päss 密码";
    let login_user = "synthetic-admin";
    let login_timestamp = 1_700_000_000u64;
    let login_nonce = [0x33u8; 32];
    let login_session = "fixed-session-token";
    let login_refresh = "fixed-refresh-token";
    let inner = sha256(password.as_bytes());
    let login_key = hkdf_sha256(&inner, &login_nonce, b"skv-login-v1/server-proof");
    let session_hash = sha256(login_session.as_bytes());
    let refresh_hash = sha256(login_refresh.as_bytes());
    let login_message = framed(&[
        FramePart::Str("skv-login-v1"),
        FramePart::Str(login_user),
        FramePart::U64(login_timestamp),
        FramePart::Bytes(&login_nonce),
        FramePart::Bytes(&session_hash),
        FramePart::Bytes(&refresh_hash),
        FramePart::Bytes(&proof_public),
    ]);
    let login_proof = hmac_sha256(login_key.as_slice(), &login_message);
    assert_ne!(hex(&login_proof), hex(&session_hash));

    let refresh_nonce = [0x77u8; 32];
    let old_refresh = "old-refresh-token";
    let new_session = "new-session-token";
    let returned_refresh = "returned-refresh-token";
    let refresh_message = framed(&[
        FramePart::Str("skv-refresh-v1"),
        FramePart::Bytes(&refresh_nonce),
        FramePart::Bytes(&sha256(old_refresh.as_bytes())),
        FramePart::Bytes(&sha256(new_session.as_bytes())),
        FramePart::Bytes(&sha256(returned_refresh.as_bytes())),
    ]);
    let refresh_signature: Signature = proof_secret.try_sign(&refresh_message).unwrap();

    let input = json!({
        "login": {
            "password": password,
            "user_name": login_user,
            "timestamp": login_timestamp,
            "nonce": hex(&login_nonce),
            "session": login_session,
            "refresh_session": login_refresh,
            "proof_public": hex(&proof_public),
        },
        "proof_public_jwk": {
            "kty": "EC",
            "crv": "P-256",
            "x": b64url_encode(&proof_public[1..33]),
            "y": b64url_encode(&proof_public[33..65]),
        },
        "refresh": {
            "nonce": hex(&refresh_nonce),
            "old_hash": hex(&sha256(old_refresh.as_bytes())),
            "new_session_hash": hex(&sha256(new_session.as_bytes())),
            "returned_refresh_hash": hex(&sha256(returned_refresh.as_bytes())),
            "signature": hex(&refresh_signature.to_bytes()),
            "other_nonce": hex(&[0x99u8; 32]),
        },
    });

    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("webcrypto_vectors.mjs");
    let mut child = Command::new("node")
        .arg(&script)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "node failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["login"]["inner"], hex(&inner), "{result}");
    assert_eq!(result["login"]["key"], hex(login_key.as_slice()));
    assert_eq!(result["login"]["proof"], hex(&login_proof));
    assert_eq!(result["signatures"]["refresh_ok"], true);
    assert_eq!(result["signatures"]["refresh_wrong_domain"], false);
    assert_eq!(result["signatures"]["refresh_stale_nonce"], false);
}
