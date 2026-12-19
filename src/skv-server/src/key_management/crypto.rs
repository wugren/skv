use super::{rsa, types::*};
use aes_gcm_siv::{Aes256GcmSiv, Nonce, Tag, aead::{AeadInPlace, KeyInit}};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use ed25519_dalek::Signer;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) const DEFAULT_KDF_MEMORY_KIB: u32 = 62 * 1024;
pub(crate) const MIN_KDF_MEMORY_KIB: u32 = 1024;
pub(crate) const MAX_KDF_MEMORY_KIB: u32 = 1024 * 1024;
pub(crate) const KDF_TIME: u32 = 4;
pub(crate) const KDF_LANES: u32 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KdfParams {
    pub(crate) memory_kib: u32,
    pub(crate) time: u32,
    pub(crate) lanes: u32,
}

impl KdfParams {
    pub(crate) const fn from_memory_kib(memory_kib: u32) -> Option<Self> {
        if memory_kib < MIN_KDF_MEMORY_KIB || memory_kib > MAX_KDF_MEMORY_KIB {
            return None;
        }
        Some(Self { memory_kib, time: KDF_TIME, lanes: KDF_LANES })
    }

    pub(crate) const fn validate(self) -> bool {
        self.memory_kib >= MIN_KDF_MEMORY_KIB
            && self.memory_kib <= MAX_KDF_MEMORY_KIB
            && self.time == KDF_TIME
            && self.lanes == KDF_LANES
    }
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { memory_kib: DEFAULT_KDF_MEMORY_KIB, time: KDF_TIME, lanes: KDF_LANES }
    }
}
pub(super) const SEALED_32_LEN: usize = 12 + 32 + 16;

pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    getrandom::getrandom(&mut bytes).map_err(|_| KeyError::Crypto)?;
    Ok(bytes)
}

pub(super) fn random_secret() -> Result<Secret32> {
    let mut bytes = Zeroizing::new([0; 32]);
    getrandom::getrandom(&mut *bytes).map_err(|_| KeyError::Crypto)?;
    Ok(bytes)
}

pub(super) fn derive(pass: &[u8], salt: &[u8; 16], kdf: KdfParams) -> Result<Secret32> {
    if !kdf.validate() {
        return Err(KeyError::InvalidFormat);
    }
    let params = Params::new(kdf.memory_kib, kdf.time, kdf.lanes, Some(32))
        .map_err(|_| KeyError::Crypto)?;
    let block_count = params.block_count();
    let mut work = Zeroizing::new(Vec::<Block>::new());
    work.try_reserve_exact(block_count).map_err(|_| KeyError::Crypto)?;
    work.resize(block_count, Block::default());
    let mut output = Zeroizing::new([0; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(pass, salt, &mut *output, &mut *work)
        .map_err(|_| KeyError::Crypto)?;
    Ok(output)
}

pub(super) fn domain_key(master: &[u8; 32], domain: &[u8]) -> Secret32 {
    let mut key = Zeroizing::new([0; 32]);
    Hkdf::<Sha256>::new(None, master)
        .expand(domain, &mut *key)
        .expect("fixed 32-byte HKDF output");
    key
}

pub(super) fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut auth = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("32-byte HMAC key");
    auth.update(data);
    auth.finalize().into_bytes().into()
}

pub(super) fn verify_mac(key: &[u8; 32], data: &[u8], expected: &[u8]) -> bool {
    let mut auth = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("32-byte HMAC key");
    auth.update(data);
    auth.verify_slice(expected).is_ok()
}

pub(super) fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub(super) fn encrypt(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<12>()?;
    let mut secret = Zeroizing::new(plain.to_vec());
    let tag = Aes256GcmSiv::new(&(*key).into())
        .encrypt_in_place_detached(&Nonce::from(nonce), aad, &mut secret)
        .map_err(|_| KeyError::Crypto)?;
    let mut cipher = Vec::with_capacity(nonce.len() + secret.len() + tag.len());
    cipher.extend_from_slice(&nonce);
    cipher.extend_from_slice(&secret);
    cipher.extend_from_slice(&tag);
    Ok(cipher)
}

pub(super) fn decrypt(key: &[u8; 32], aad: &[u8], cipher: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if cipher.len() < 28 {
        return Err(KeyError::InvalidFormat);
    }
    let (nonce, tail) = cipher.split_at(12);
    let (body, tag) = tail.split_at(tail.len() - 16);
    let mut plain = Zeroizing::new(body.to_vec());
    Aes256GcmSiv::new(&(*key).into())
        .decrypt_in_place_detached(Nonce::from_slice(nonce), aad, &mut plain, Tag::from_slice(tag))
        .map_err(|_| KeyError::InvalidFormat)?;
    Ok(plain)
}

pub(super) fn secret_from(bytes: &[u8]) -> Result<Secret32> {
    let mut out = Zeroizing::new([0; 32]);
    if bytes.len() != out.len() {
        return Err(KeyError::InvalidFormat);
    }
    out.copy_from_slice(bytes);
    Ok(out)
}

pub(super) fn ssh_string(dst: &mut Vec<u8>, data: &[u8]) {
    dst.extend_from_slice(&(data.len() as u32).to_be_bytes());
    dst.extend_from_slice(data);
}

pub(super) fn ssh_positive_mpint(dst: &mut Vec<u8>, bytes: &[u8]) {
    let start = bytes.iter().position(|value| *value != 0).unwrap_or(bytes.len());
    let bytes = &bytes[start..];
    if bytes.first().is_some_and(|first| first & 0x80 != 0) {
        dst.extend_from_slice(&((bytes.len() + 1) as u32).to_be_bytes());
        dst.push(0);
        dst.extend_from_slice(bytes);
    } else {
        ssh_string(dst, bytes);
    }
}

pub(super) fn make_private(algo: KeyAlgorithm) -> Result<PlainPrivateKey> {
    if algo == KeyAlgorithm::Rsa {
        return rsa::generate();
    }
    loop {
        let secret = random_secret()?;
        if algo == KeyAlgorithm::Ed25519 || p256::ecdsa::SigningKey::from_slice(secret.as_slice()).is_ok() {
            return Ok(PlainPrivateKey::Fixed(secret));
        }
    }
}

pub(super) fn public_blob(algo: KeyAlgorithm, secret: &PlainPrivateKey) -> Result<Vec<u8>> {
    let mut blob = Vec::new();
    ssh_string(&mut blob, algo.name().as_bytes());
    match (algo, secret) {
        (KeyAlgorithm::Ed25519, PlainPrivateKey::Fixed(secret)) => {
            let key = ed25519_dalek::SigningKey::from_bytes(secret);
            ssh_string(&mut blob, key.verifying_key().as_bytes());
        }
        (KeyAlgorithm::EcdsaP256, PlainPrivateKey::Fixed(secret)) => {
            let key = p256::ecdsa::SigningKey::from_slice(secret.as_slice()).map_err(|_| KeyError::InvalidFormat)?;
            ssh_string(&mut blob, b"nistp256");
            ssh_string(&mut blob, key.verifying_key().to_encoded_point(false).as_bytes());
        }
        (KeyAlgorithm::Rsa, PlainPrivateKey::Rsa(key)) => rsa::append_public(&mut blob, key),
        _ => return Err(KeyError::AlgorithmMismatch),
    }
    Ok(blob)
}

pub(super) fn ssh_sign(algo: SshSignatureAlgorithm, secret: &PlainPrivateKey, data: &[u8]) -> Result<SshSignature> {
    let mut blob = Vec::new();
    ssh_string(&mut blob, algo.name().as_bytes());
    match (algo, secret) {
        (SshSignatureAlgorithm::Ed25519, PlainPrivateKey::Fixed(secret)) => {
            let key = ed25519_dalek::SigningKey::from_bytes(secret);
            let signature = key.try_sign(data).map_err(|_| KeyError::Crypto)?;
            ssh_string(&mut blob, &signature.to_bytes());
        }
        (SshSignatureAlgorithm::EcdsaP256, PlainPrivateKey::Fixed(secret)) => {
            let key = p256::ecdsa::SigningKey::from_slice(secret.as_slice()).map_err(|_| KeyError::InvalidFormat)?;
            let signature: p256::ecdsa::Signature = key.try_sign(data).map_err(|_| KeyError::Crypto)?;
            let mut payload = Vec::new();
            ssh_positive_mpint(&mut payload, &signature.r().to_bytes());
            ssh_positive_mpint(&mut payload, &signature.s().to_bytes());
            ssh_string(&mut blob, &payload);
        }
        (_, PlainPrivateKey::Rsa(key)) => ssh_string(&mut blob, &rsa::sign(algo, key, data)?),
        _ => return Err(KeyError::AlgorithmMismatch),
    }
    Ok(SshSignature(blob))
}
