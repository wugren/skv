//! Shared framing, digest and server proof primitives for administrator protocols.

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::config::AdminAuthError;

pub enum FramePart<'a> {
    Bytes(&'a [u8]),
    Str(&'a str),
    U64(u64),
}

pub fn framed(parts: &[FramePart<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        let owned;
        let data: &[u8] = match part {
            FramePart::Bytes(bytes) => bytes,
            FramePart::Str(text) => text.as_bytes(),
            FramePart::U64(value) => {
                owned = value.to_string();
                owned.as_bytes()
            }
        };
        out.extend_from_slice(&(data.len() as u16).to_be_bytes());
        out.extend_from_slice(data);
    }
    out
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn hkdf_sha256(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut *out)
        .expect("fixed 32-byte HKDF output");
    out
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut auth = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    auth.update(message);
    auth.finalize().into_bytes().into()
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn b64url_decode_canonical(text: &str, max_len: usize) -> Option<Vec<u8>> {
    if text.is_empty() || text.len() > max_len.saturating_mul(4).div_ceil(3) {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(text.as_bytes()).ok()?;
    if bytes.len() > max_len || URL_SAFE_NO_PAD.encode(&bytes) != text {
        return None;
    }
    Some(bytes)
}

pub fn b64url_decode_exact<const N: usize>(text: &str) -> Option<[u8; N]> {
    let bytes = b64url_decode_canonical(text, N)?;
    bytes.try_into().ok()
}

#[derive(Clone)]
pub struct ProofKey {
    key: SigningKey,
    public: [u8; 65],
}

impl ProofKey {
    pub fn generate() -> Result<Self, AdminAuthError> {
        loop {
            let mut seed = Zeroizing::new([0u8; 32]);
            getrandom::getrandom(seed.as_mut()).map_err(|_| AdminAuthError::Unavailable)?;
            let Ok(key) = SigningKey::from_slice(seed.as_ref()) else {
                continue;
            };
            let point = key.verifying_key().to_encoded_point(false);
            let raw = point.as_bytes();
            let public: [u8; 65] = raw
                .try_into()
                .map_err(|_| AdminAuthError::InvalidSigningKey)?;
            return Ok(Self { key, public });
        }
    }

    pub fn public_bytes(&self) -> [u8; 65] {
        self.public
    }

    pub fn sign(&self, message: &[u8]) -> Option<[u8; 64]> {
        let signature: Signature = self.key.try_sign(message).ok()?;
        signature.to_bytes().as_slice().try_into().ok()
    }
}

#[cfg(test)]
pub(crate) fn verify_signature(public: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use p256::ecdsa::{VerifyingKey, signature::Verifier};
    let Ok(key) = VerifyingKey::from_sec1_bytes(public) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(signature) else {
        return false;
    };
    key.verify(message, &signature).is_ok()
}
