use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519Key};
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey as EcdsaKey};

use crate::key_management::{KeyAlgorithm, SshSignatureAlgorithm};

const SSH_MSG_USERAUTH_REQUEST: u8 = 50;
const METHOD_PUBLICKEY: &[u8] = b"publickey";
const METHOD_HOSTBOUND: &[u8] = b"publickey-hostbound-v00@openssh.com";
const SERVICE_CONNECTION: &[u8] = b"ssh-connection";
const MAX_USERNAME: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ProtocolError {
    Malformed,
    UnsupportedAlgorithm,
    Mismatch,
}

pub(crate) enum PublicKey {
    Ed25519(Ed25519Key),
    EcdsaP256(EcdsaKey),
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, ProtocolError> {
        let byte = *self.bytes.get(self.pos).ok_or(ProtocolError::Malformed)?;
        self.pos += 1;
        Ok(byte)
    }

    fn read_u32(&mut self) -> Result<u32, ProtocolError> {
        let end = self.pos.checked_add(4).ok_or(ProtocolError::Malformed)?;
        let raw = self
            .bytes
            .get(self.pos..end)
            .ok_or(ProtocolError::Malformed)?;
        self.pos = end;
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn read_string(&mut self) -> Result<&'a [u8], ProtocolError> {
        let len = self.read_u32()? as usize;
        let end = self.pos.checked_add(len).ok_or(ProtocolError::Malformed)?;
        let value = self
            .bytes
            .get(self.pos..end)
            .ok_or(ProtocolError::Malformed)?;
        self.pos = end;
        Ok(value)
    }

    fn finish(&self) -> Result<(), ProtocolError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(ProtocolError::Malformed)
        }
    }
}

// Session binding and hostbound login continue to accept only these host key types.
pub(crate) fn parse_public_key_blob(blob: &[u8]) -> Result<(KeyAlgorithm, PublicKey), ProtocolError> {
    let mut cursor = Cursor::new(blob);
    let kind = cursor.read_string()?;
    match kind {
        b"ssh-ed25519" => {
            let raw = cursor.read_string()?;
            cursor.finish()?;
            let bytes: [u8; 32] = raw.try_into().map_err(|_| ProtocolError::Malformed)?;
            let key = Ed25519Key::from_bytes(&bytes).map_err(|_| ProtocolError::Malformed)?;
            Ok((KeyAlgorithm::Ed25519, PublicKey::Ed25519(key)))
        }
        b"ecdsa-sha2-nistp256" => {
            let curve = cursor.read_string()?;
            if curve != b"nistp256" {
                return Err(ProtocolError::Malformed);
            }
            let point = cursor.read_string()?;
            cursor.finish()?;
            if point.first() != Some(&0x04) {
                return Err(ProtocolError::Malformed);
            }
            let key = EcdsaKey::from_sec1_bytes(point).map_err(|_| ProtocolError::Malformed)?;
            Ok((KeyAlgorithm::EcdsaP256, PublicKey::EcdsaP256(key)))
        }
        _ => Err(ProtocolError::UnsupportedAlgorithm),
    }
}

pub(crate) fn parse_user_key_algorithm(blob: &[u8]) -> Result<KeyAlgorithm, ProtocolError> {
    let mut cursor = Cursor::new(blob);
    if cursor.read_string()? != b"ssh-rsa" {
        return parse_public_key_blob(blob).map(|(algorithm, _)| algorithm);
    }
    let e = read_positive_mpint(&mut cursor, 5)?;
    let n = read_positive_mpint(&mut cursor, 512)?;
    cursor.finish()?;
    let n = rsa::BoxedUint::from_be_slice_vartime(n);
    if !matches!(n.bit_width(), 2048 | 3072 | 4096) {
        return Err(ProtocolError::Malformed);
    }
    rsa::PublicKey::new(n, rsa::BoxedUint::from_be_slice_vartime(e))
        .map_err(|_| ProtocolError::Malformed)?;
    Ok(KeyAlgorithm::Rsa)
}

pub(crate) fn signature_algorithm(key: KeyAlgorithm, flags: u32) -> Option<SshSignatureAlgorithm> {
    match (key, flags) {
        (KeyAlgorithm::Ed25519 | KeyAlgorithm::EcdsaP256, 0) => {
            Some(SshSignatureAlgorithm::for_key(key))
        }
        (KeyAlgorithm::Rsa, 2) => Some(SshSignatureAlgorithm::RsaSha256),
        (KeyAlgorithm::Rsa, 4) => Some(SshSignatureAlgorithm::RsaSha512),
        _ => None,
    }
}

fn read_positive_mpint<'a>(cursor: &mut Cursor<'a>, max_len: usize) -> Result<&'a [u8], ProtocolError> {
    let raw = cursor.read_string()?;
    if raw.is_empty() || raw[0] & 0x80 != 0 {
        return Err(ProtocolError::Malformed);
    }
    let trimmed = if raw[0] == 0 {
        if raw.len() > 1 && raw[1] & 0x80 == 0 {
            return Err(ProtocolError::Malformed);
        }
        &raw[1..]
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed.len() > max_len {
        return Err(ProtocolError::Malformed);
    }
    Ok(trimmed)
}

fn read_mpint_scalar(cursor: &mut Cursor<'_>) -> Result<[u8; 32], ProtocolError> {
    let trimmed = read_positive_mpint(cursor, 32)?;
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Ok(out)
}

pub(crate) fn verify_ssh_signature(
    key: &PublicKey,
    data: &[u8],
    signature_blob: &[u8],
) -> Result<bool, ProtocolError> {
    let mut cursor = Cursor::new(signature_blob);
    let algorithm = cursor.read_string()?;
    let signature = cursor.read_string()?;
    cursor.finish()?;
    match key {
        PublicKey::Ed25519(key) => {
            if algorithm != b"ssh-ed25519" {
                return Err(ProtocolError::Mismatch);
            }
            let signature =
                Ed25519Signature::from_slice(signature).map_err(|_| ProtocolError::Malformed)?;
            Ok(key.verify(data, &signature).is_ok())
        }
        PublicKey::EcdsaP256(key) => {
            if algorithm != b"ecdsa-sha2-nistp256" {
                return Err(ProtocolError::Mismatch);
            }
            let mut fields = Cursor::new(signature);
            let r = read_mpint_scalar(&mut fields)?;
            let s = read_mpint_scalar(&mut fields)?;
            fields.finish()?;
            let signature = EcdsaSignature::from_scalars(
                p256::FieldBytes::from(r),
                p256::FieldBytes::from(s),
            )
            .map_err(|_| ProtocolError::Malformed)?;
            Ok(key.verify(data, &signature).is_ok())
        }
    }
}

pub(crate) fn verify_host_binding(
    host_key_blob: &[u8],
    session_id: &[u8],
    host_signature: &[u8],
) -> Result<bool, ProtocolError> {
    if session_id.is_empty() {
        return Err(ProtocolError::Malformed);
    }
    let (_, key) = parse_public_key_blob(host_key_blob)?;
    verify_ssh_signature(&key, session_id, host_signature)
}

pub(crate) struct LoginData<'a> {
    pub(crate) algorithm: KeyAlgorithm,
    pub(crate) session_id: &'a [u8],
    pub(crate) public_key_blob: &'a [u8],
}

fn valid_username(bytes: &[u8]) -> Option<&str> {
    let text = std::str::from_utf8(bytes).ok()?;
    if text.is_empty() || text.len() > MAX_USERNAME || text.chars().any(char::is_control) {
        return None;
    }
    Some(text)
}

pub(crate) fn parse_login_data<'a>(
    data: &'a [u8],
    expected_host_key: Option<&[u8]>,
    requested_key: &[u8],
    requested_algorithm: SshSignatureAlgorithm,
) -> Result<LoginData<'a>, ProtocolError> {
    let mut cursor = Cursor::new(data);
    let session_id = cursor.read_string()?;
    if expected_host_key.is_none() && session_id.is_empty() {
        return Err(ProtocolError::Malformed);
    }
    if cursor.read_u8()? != SSH_MSG_USERAUTH_REQUEST {
        return Err(ProtocolError::Malformed);
    }
    let _username = valid_username(cursor.read_string()?).ok_or(ProtocolError::Malformed)?;
    if cursor.read_string()? != SERVICE_CONNECTION {
        return Err(ProtocolError::Mismatch);
    }
    let method = cursor.read_string()?;
    let hostbound = match method {
        METHOD_PUBLICKEY => false,
        METHOD_HOSTBOUND => true,
        _ => return Err(ProtocolError::Mismatch),
    };
    if cursor.read_u8()? != 1 {
        return Err(ProtocolError::Malformed);
    }
    let algorithm = cursor.read_string()?;
    let key_algorithm = requested_algorithm.key_algorithm();
    if algorithm != requested_algorithm.name().as_bytes() {
        return Err(ProtocolError::Mismatch);
    }
    let public_key_blob = cursor.read_string()?;
    if public_key_blob != requested_key {
        return Err(ProtocolError::Mismatch);
    }
    if parse_user_key_algorithm(public_key_blob)? != key_algorithm {
        return Err(ProtocolError::Mismatch);
    }
    if hostbound {
        let host_key = cursor.read_string()?;
        if expected_host_key.is_some_and(|expected| host_key != expected) {
            return Err(ProtocolError::Mismatch);
        }
        parse_public_key_blob(host_key)?;
    }
    cursor.finish()?;
    Ok(LoginData {
        algorithm: key_algorithm,
        session_id,
        public_key_blob,
    })
}
