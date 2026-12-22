use std::io;

use ed25519_dalek::{Signature as Ed25519Signature, Verifier as _, VerifyingKey as Ed25519Key};
use p256::ecdsa::{Signature as EcdsaSignature, VerifyingKey as EcdsaKey};
use rsa::sha2::{Digest, Sha256, Sha512};
use rsa::Pkcs1v15Sign;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub(crate) const MAX_FRAME: usize = 262_144;

pub(crate) const SSH_AGENT_FAILURE: u8 = 5;
pub(crate) const SSH_AGENT_SUCCESS: u8 = 6;
pub(crate) const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
pub(crate) const SSH_AGENT_IDENTITIES_ANSWER: u8 = 12;
pub(crate) const SSH_AGENTC_SIGN_REQUEST: u8 = 13;
pub(crate) const SSH_AGENT_SIGN_RESPONSE: u8 = 14;
pub(crate) const SSH_AGENTC_EXTENSION: u8 = 27;

pub(crate) const EXTENSION_SESSION_BIND: &[u8] = b"session-bind@openssh.com";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AgentKey {
    pub key_blob: Vec<u8>,
    pub key_id: String,
    pub comment: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum AgentRequest {
    RequestIdentities,
    Sign {
        key_blob: Vec<u8>,
        data: Vec<u8>,
        flags: u32,
    },
    SessionBind {
        host_key: Vec<u8>,
        session_id: Vec<u8>,
        signature: Vec<u8>,
        is_forwarding: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DecodeError {
    Unsupported,
    Malformed,
}

struct Cursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, DecodeError> {
        let value = *self.bytes.get(self.pos).ok_or(DecodeError::Malformed)?;
        self.pos += 1;
        Ok(value)
    }

    fn read_u32(&mut self) -> Result<u32, DecodeError> {
        let end = self.pos.checked_add(4).ok_or(DecodeError::Malformed)?;
        let raw = self
            .bytes
            .get(self.pos..end)
            .ok_or(DecodeError::Malformed)?;
        self.pos = end;
        Ok(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
    }

    fn read_string(&mut self) -> Result<&'a [u8], DecodeError> {
        let len = self.read_u32()? as usize;
        let end = self.pos.checked_add(len).ok_or(DecodeError::Malformed)?;
        let value = self
            .bytes
            .get(self.pos..end)
            .ok_or(DecodeError::Malformed)?;
        self.pos = end;
        Ok(value)
    }

    fn finish(&self) -> Result<(), DecodeError> {
        if self.pos == self.bytes.len() {
            Ok(())
        } else {
            Err(DecodeError::Malformed)
        }
    }
}

pub(crate) fn decode_request(payload: &[u8]) -> Result<AgentRequest, DecodeError> {
    let mut cursor = Cursor::new(payload);
    let message_type = cursor.read_u8()?;
    match message_type {
        SSH_AGENTC_REQUEST_IDENTITIES => {
            cursor.finish()?;
            Ok(AgentRequest::RequestIdentities)
        }
        SSH_AGENTC_SIGN_REQUEST => {
            let key_blob = cursor.read_string()?.to_vec();
            let data = cursor.read_string()?.to_vec();
            let flags = cursor.read_u32()?;
            cursor.finish()?;
            Ok(AgentRequest::Sign {
                key_blob,
                data,
                flags,
            })
        }
        SSH_AGENTC_EXTENSION => {
            let name = cursor.read_string()?;
            if name != EXTENSION_SESSION_BIND {
                return Err(DecodeError::Unsupported);
            }
            let host_key = cursor.read_string()?.to_vec();
            let session_id = cursor.read_string()?.to_vec();
            let signature = cursor.read_string()?.to_vec();
            let forwarding = match cursor.read_u8()? {
                0 => false,
                1 => true,
                _ => return Err(DecodeError::Malformed),
            };
            cursor.finish()?;
            Ok(AgentRequest::SessionBind {
                host_key,
                session_id,
                signature,
                is_forwarding: forwarding,
            })
        }
        _ => Err(DecodeError::Unsupported),
    }
}

pub(crate) fn push_string(out: &mut Vec<u8>, value: &[u8]) {
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

pub(crate) fn identities_answer(keys: &[AgentKey]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(SSH_AGENT_IDENTITIES_ANSWER);
    out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for key in keys {
        push_string(&mut out, &key.key_blob);
        push_string(&mut out, key.comment.as_bytes());
    }
    out
}

pub(crate) fn sign_response(signature_blob: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.push(SSH_AGENT_SIGN_RESPONSE);
    push_string(&mut out, signature_blob);
    out
}

pub(crate) fn failure_response() -> Vec<u8> {
    vec![SSH_AGENT_FAILURE]
}

pub(crate) fn success_response() -> Vec<u8> {
    vec![SSH_AGENT_SUCCESS]
}

async fn read_exact_or_eof<R: AsyncRead + Unpin>(
    reader: &mut R,
    buffer: &mut [u8],
) -> io::Result<bool> {
    let mut filled = 0;
    while filled < buffer.len() {
        let read = reader.read(&mut buffer[filled..]).await?;
        if read == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated agent frame",
            ));
        }
        filled += read;
    }
    Ok(true)
}

pub(crate) async fn read_frame<R: AsyncRead + Unpin>(
    reader: &mut R,
) -> io::Result<Option<Vec<u8>>> {
    let mut length = [0u8; 4];
    if !read_exact_or_eof(reader, &mut length).await? {
        return Ok(None);
    }
    let length = u32::from_be_bytes(length) as usize;
    if !(1..=MAX_FRAME).contains(&length) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid agent frame length",
        ));
    }
    let mut payload = vec![0u8; length];
    reader.read_exact(&mut payload).await?;
    Ok(Some(payload))
}

pub(crate) async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    payload: &[u8],
) -> io::Result<()> {
    let length = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    writer.write_all(&length.to_be_bytes()).await?;
    writer.write_all(payload).await?;
    writer.flush().await
}

enum PublicKey {
    Ed25519(Ed25519Key),
    EcdsaP256(EcdsaKey),
    Rsa(rsa::PublicKey),
}

impl PublicKey {
    fn algorithm(&self) -> &'static str {
        match self {
            Self::Ed25519(_) => "ssh-ed25519",
            Self::EcdsaP256(_) => "ecdsa-sha2-nistp256",
            Self::Rsa(_) => "ssh-rsa",
        }
    }

    fn signature_algorithm(&self, flags: u32) -> Option<&'static str> {
        match (self, flags) {
            (Self::Ed25519(_) | Self::EcdsaP256(_), 0) => Some(self.algorithm()),
            (Self::Rsa(_), 2) => Some("rsa-sha2-256"),
            (Self::Rsa(_), 4) => Some("rsa-sha2-512"),
            _ => None,
        }
    }
}

pub(crate) fn key_algorithm(blob: &[u8]) -> Option<&'static str> {
    Some(parse_public_key(blob)?.algorithm())
}

pub(crate) fn valid_sign_flags(blob: &[u8], flags: u32) -> bool {
    parse_public_key(blob).is_some_and(|key| key.signature_algorithm(flags).is_some())
}

fn parse_public_key(blob: &[u8]) -> Option<PublicKey> {
    let mut cursor = Cursor::new(blob);
    let kind = cursor.read_string().ok()?;
    match kind {
        b"ssh-ed25519" => {
            let raw = cursor.read_string().ok()?;
            cursor.finish().ok()?;
            let bytes: [u8; 32] = raw.try_into().ok()?;
            let key = Ed25519Key::from_bytes(&bytes).ok()?;
            Some(PublicKey::Ed25519(key))
        }
        b"ecdsa-sha2-nistp256" => {
            let curve = cursor.read_string().ok()?;
            if curve != b"nistp256" {
                return None;
            }
            let point = cursor.read_string().ok()?;
            cursor.finish().ok()?;
            if point.first() != Some(&0x04) {
                return None;
            }
            let key = EcdsaKey::from_sec1_bytes(point).ok()?;
            Some(PublicKey::EcdsaP256(key))
        }
        b"ssh-rsa" => {
            let e = read_positive_mpint(&mut cursor, 5)?;
            let n = read_positive_mpint(&mut cursor, 512)?;
            cursor.finish().ok()?;
            let n = rsa::BoxedUint::from_be_slice_vartime(n);
            if !matches!(n.bit_width(), 2048 | 3072 | 4096) {
                return None;
            }
            let key = rsa::PublicKey::new(n, rsa::BoxedUint::from_be_slice_vartime(e)).ok()?;
            Some(PublicKey::Rsa(key))
        }
        _ => None,
    }
}

fn read_positive_mpint<'a>(cursor: &mut Cursor<'a>, max_len: usize) -> Option<&'a [u8]> {
    let raw = cursor.read_string().ok()?;
    if raw.is_empty() || raw[0] & 0x80 != 0 {
        return None;
    }
    let trimmed = if raw[0] == 0 {
        if raw.len() > 1 && raw[1] & 0x80 == 0 {
            return None;
        }
        &raw[1..]
    } else {
        raw
    };
    if trimmed.is_empty() || trimmed.len() > max_len {
        return None;
    }
    Some(trimmed)
}

fn read_mpint_scalar(cursor: &mut Cursor<'_>) -> Option<[u8; 32]> {
    let trimmed = read_positive_mpint(cursor, 32)?;
    let mut out = [0u8; 32];
    out[32 - trimmed.len()..].copy_from_slice(trimmed);
    Some(out)
}

pub(crate) fn verify_signature(
    key_blob: &[u8],
    data: &[u8],
    signature_blob: &[u8],
    flags: u32,
) -> bool {
    let Some(key) = parse_public_key(key_blob) else {
        return false;
    };
    let mut cursor = Cursor::new(signature_blob);
    let Ok(algorithm) = cursor.read_string() else {
        return false;
    };
    let Ok(signature) = cursor.read_string() else {
        return false;
    };
    if cursor.finish().is_err()
        || key.signature_algorithm(flags).map(str::as_bytes) != Some(algorithm)
    {
        return false;
    }
    match key {
        PublicKey::Ed25519(key) => {
            let Ok(signature) = Ed25519Signature::from_slice(signature) else {
                return false;
            };
            key.verify(data, &signature).is_ok()
        }
        PublicKey::EcdsaP256(key) => {
            let mut fields = Cursor::new(signature);
            let Some(r) = read_mpint_scalar(&mut fields) else {
                return false;
            };
            let Some(s) = read_mpint_scalar(&mut fields) else {
                return false;
            };
            if fields.finish().is_err() {
                return false;
            }
            let Ok(signature) = EcdsaSignature::from_scalars(
                p256::FieldBytes::from(r),
                p256::FieldBytes::from(s),
            ) else {
                return false;
            };
            key.verify(data, &signature).is_ok()
        }
        PublicKey::Rsa(key) => match flags {
            2 => key
                .verify(Pkcs1v15Sign::new::<Sha256>(), &Sha256::digest(data), signature)
                .is_ok(),
            4 => key
                .verify(Pkcs1v15Sign::new::<Sha512>(), &Sha512::digest(data), signature)
                .is_ok(),
            _ => false,
        },
    }
}
