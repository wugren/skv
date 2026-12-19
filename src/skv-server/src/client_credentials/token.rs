use super::policy::{AkId, ClientCredential, ClientId, CredentialError, Result};use sha2::{Digest, Sha256};
use std::fmt::{self, Write};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const PREFIX: &str = "skv_ak_";
const ENCODED_LEN: usize = 52;
const DIGEST_DOMAIN: &[u8] = b"skv-client-credential-v1\0";

pub(super) fn digest(encoded: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(DIGEST_DOMAIN);
    hasher.update(encoded.as_bytes());
    hasher.finalize().into()
}

pub(super) fn digest_matches(expected: &[u8; 32], supplied: &[u8; 32]) -> bool {
    bool::from(expected.ct_eq(supplied))
}

pub(crate) fn random_client_id() -> Result<ClientId> {
    let mut id = [0; 16];
    random_bytes(&mut id)?;
    Ok(ClientId(id))
}

pub(crate) struct IssuedCredential {
    pub(crate) credential: ClientCredential,
    token: Zeroizing<String>,
}

impl IssuedCredential {
    pub(super) fn new(credential: ClientCredential, secret: &str) -> Self {
        let mut token = Zeroizing::new(String::with_capacity(PREFIX.len() + 33 + ENCODED_LEN));
        token.push_str(PREFIX);
        for byte in credential.ak_id.0 {
            write!(token, "{byte:02x}").expect("writing into String is infallible");
        }
        token.push('_');
        token.push_str(secret);
        Self { credential, token }
    }

    pub(crate) fn expose_token(&self) -> &str {
        self.token.as_str()
    }
}

impl fmt::Debug for IssuedCredential {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("IssuedCredential")
            .field("ak_id", &self.credential.ak_id)
            .field("token", &"[REDACTED]")
            .finish()
    }
}

pub(super) fn random_bytes(bytes: &mut [u8]) -> Result<()> {
    getrandom::getrandom(bytes).map_err(|_| CredentialError::Random)
}

pub(super) fn make_secret(
    random: &mut impl FnMut(&mut [u8]) -> Result<()>,
) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new([0; 32]);
    random(raw.as_mut())?;
    let mut out = Zeroizing::new(String::with_capacity(ENCODED_LEN));
    let mut buffer = Zeroizing::new(0_u16);
    let mut count = 0;
    for &byte in raw.iter() {
        *buffer = (*buffer << 8) | u16::from(byte);
        count += 8;
        while count >= 5 {
            count -= 5;
            out.push(char::from(ALPHABET[usize::from((*buffer >> count) & 31)]));
        }
        *buffer &= (1 << count) - 1;
    }
    if count != 0 {
        out.push(char::from(ALPHABET[usize::from(*buffer << (5 - count))]));
    }
    Ok(out)
}

pub(super) fn secret_is_canonical(secret: &str) -> bool {
    let bytes = secret.as_bytes();
    bytes.len() == ENCODED_LEN
        && bytes.iter().all(|&c| c.is_ascii_uppercase() || (b'2'..=b'7').contains(&c))
        // The 52nd symbol has one significant bit and four zero pad bits.
        && matches!(bytes[ENCODED_LEN - 1], b'A' | b'Q')
}

pub(crate) fn parse_token(text: &str) -> Result<(AkId, &str)> {
    let (hex, secret) = text.strip_prefix(PREFIX).and_then(|v| v.split_once('_'))
        .ok_or(CredentialError::Denied)?;
    if hex.len() != 32 || !secret_is_canonical(secret) {
        return Err(CredentialError::Denied);
    }
    fn nibble(c: u8) -> Option<u8> {
        match c {
            b'0'..=b'9' => Some(c - b'0'),
            b'a'..=b'f' => Some(c - b'a' + 10),
            _ => None,
        }
    }
    let mut id = [0; 16];
    for (byte, pair) in id.iter_mut().zip(hex.as_bytes().chunks_exact(2)) {
        let hi = nibble(pair[0]).ok_or(CredentialError::Denied)?;
        let lo = nibble(pair[1]).ok_or(CredentialError::Denied)?;
        *byte = (hi << 4) | lo;
    }
    Ok((AkId(id), secret))
}
