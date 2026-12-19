use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use tls_server::{Limits, Server};

/// A distinct synthetic identity for each test login authority.
pub fn endpoint(seed: u8, limits: Limits) -> (Server, [u8; 65]) {
    let key = SigningKey::from_slice(&[seed; 32]).unwrap();
    let point = key.verifying_key().to_encoded_point(false);
    let public = point.as_bytes().try_into().unwrap();
    let server = Server::new(
        public,
        move |msg| {
            let signature: Signature = key.sign(msg);
            Some(signature.to_bytes().into())
        },
        limits,
    )
    .unwrap();
    (server, public)
}
