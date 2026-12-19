use skv_server::account::{
    FramePart, ProofKey, b64url_decode_exact, b64url_encode, framed, hkdf_sha256, hmac_sha256,
    sha256,
};

#[test]
fn new_public_protocol_exports_are_usable() {
    let message = framed(&[
        FramePart::Str("consumer-check"),
        FramePart::Bytes(&sha256(b"data")),
        FramePart::U64(42),
    ]);
    assert!(!message.is_empty());
    let key = hkdf_sha256(b"ikm", b"salt", b"info");
    assert_eq!(key.as_slice().len(), 32);
    assert_eq!(hmac_sha256(key.as_slice(), &message).len(), 32);
    let encoded = b64url_encode(&[1u8; 32]);
    assert_eq!(b64url_decode_exact::<32>(&encoded), Some([1u8; 32]));
    let proof = ProofKey::generate().unwrap();
    assert_eq!(proof.public_bytes()[0], 0x04);
    assert!(proof.sign(&message).is_some());
}
