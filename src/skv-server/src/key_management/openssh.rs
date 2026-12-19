//! Single, unencrypted openssh-key-v1 records. The file comment is never
//! promoted to public metadata; only the caller's explicit metadata is used.
use super::{KeyAlgorithm, KeyError, Result, crypto, rsa, types::PlainPrivateKey};
use base64::{Engine, engine::general_purpose::STANDARD};
use zeroize::Zeroizing;

const BEGIN: &str = "-----BEGIN OPENSSH PRIVATE KEY-----";
const END: &str = "-----END OPENSSH PRIVATE KEY-----";
// magic, cipher "none", KDF "none", empty KDF options, key count 1.
const HEADER: &[u8] = b"openssh-key-v1\0\
    \0\0\0\x04none\0\0\0\x04none\0\0\0\0\0\0\0\x01";
const MAX_INPUT: usize = 16 * 1024;
const LINE_WIDTH: usize = 70;

fn string<'a>(input: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (len, rest) = input.split_first_chunk::<4>().ok_or(KeyError::InvalidFormat)?;
    let (value, tail) = rest.split_at_checked(u32::from_be_bytes(*len) as usize)
        .ok_or(KeyError::InvalidFormat)?;
    *input = tail;
    Ok(value)
}

fn unarmor(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if bytes.len() > MAX_INPUT {
        return Err(KeyError::TooLarge);
    }
    let mut lines = std::str::from_utf8(bytes).map_err(|_| KeyError::InvalidFormat)?.lines();
    if lines.next() != Some(BEGIN) || lines.next_back() != Some(END) {
        return Err(KeyError::InvalidFormat);
    }
    let mut encoded = Zeroizing::new(Vec::with_capacity(bytes.len()));
    for line in lines {
        if line.is_empty() {
            return Err(KeyError::InvalidFormat);
        }
        encoded.extend_from_slice(line.as_bytes());
    }
    let mut raw = Zeroizing::new(vec![0; encoded.len()]);
    let len = STANDARD.decode_slice(&*encoded, &mut raw).map_err(|_| KeyError::InvalidFormat)?;
    raw.truncate(len);
    Ok(raw)
}

pub(super) fn positive_mpint<'a>(fields: &mut &'a [u8]) -> Result<&'a [u8]> {
    // Positive, minimally encoded SSH mpint. A leading zero is mandatory
    // exactly when the high bit of the unsigned magnitude is set.
    let mpint = string(fields)?;
    match mpint {
        [0, 0x80..=0xff, ..] => Ok(&mpint[1..]),
        [1..=0x7f, ..] => Ok(mpint),
        _ => Err(KeyError::InvalidFormat),
    }
}

fn p256_scalar(magnitude: &[u8]) -> Result<PlainPrivateKey> {
    let mut scalar = Zeroizing::new([0; 32]);
    let start = scalar.len().checked_sub(magnitude.len()).ok_or(KeyError::InvalidFormat)?;
    scalar[start..].copy_from_slice(magnitude);
    Ok(PlainPrivateKey::Fixed(scalar))
}

pub(super) fn parse(bytes: &[u8]) -> Result<(KeyAlgorithm, PlainPrivateKey)> {
    let raw = unarmor(bytes)?;
    let mut body = raw.strip_prefix(HEADER).ok_or(KeyError::InvalidFormat)?;
    let public = string(&mut body)?;
    let private = string(&mut body)?;
    if !body.is_empty() || private.len() % 8 != 0 {
        return Err(KeyError::InvalidFormat);
    }
    let (check, fields) = private.split_at_checked(8).ok_or(KeyError::InvalidFormat)?;
    if check[..4] != check[4..] {
        return Err(KeyError::InvalidFormat);
    }
    let mut fields = fields;
    let mut public_fields = public;
    let name = std::str::from_utf8(string(&mut public_fields)?).map_err(|_| KeyError::InvalidFormat)?;
    let algorithm = KeyAlgorithm::parse(name).map_err(|_| KeyError::InvalidFormat)?;
    if string(&mut fields)? != name.as_bytes() {
        return Err(KeyError::InvalidFormat);
    }
    // RSA reverses the public components in the private section. The other
    // formats repeat the complete public fields in their original order.
    if algorithm != KeyAlgorithm::Rsa {
        fields = fields.strip_prefix(public_fields).ok_or(KeyError::InvalidFormat)?;
    }
    let secret = match algorithm {
        KeyAlgorithm::Ed25519 => {
            let key = string(&mut fields)?;
            if key.len() != 64 || string(&mut public_fields)? != &key[32..] {
                return Err(KeyError::InvalidFormat);
            }
            PlainPrivateKey::Fixed(crypto::secret_from(&key[..32])?)
        }
        KeyAlgorithm::EcdsaP256 => p256_scalar(positive_mpint(&mut fields)?)?,
        KeyAlgorithm::Rsa => rsa::parse(&mut fields)?,
    };
    let comment = string(&mut fields)?;
    if comment.contains(&0) || fields.len() > 8
        || !fields.iter().copied().eq(1..=fields.len() as u8)
        || crypto::public_blob(algorithm, &secret)? != public
    {
        return Err(KeyError::InvalidFormat);
    }
    if let PlainPrivateKey::Rsa(key) = &secret {
        rsa::validate_primes(key)?;
    }
    Ok((algorithm, secret))
}

pub(super) fn encode(
    algorithm: KeyAlgorithm,
    secret: &PlainPrivateKey,
    public: &[u8],
    comment: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if crypto::public_blob(algorithm, secret)? != public {
        return Err(KeyError::InvalidFormat);
    }
    // Reserve maximum field sizes so no plaintext allocation is abandoned
    // by Vec growth before its Zeroizing guard runs.
    let fields_len = match algorithm {
        KeyAlgorithm::Rsa => 4 + algorithm.name().len() + rsa::MAX_PRIVATE,
        _ => public.len() + 68,
    };
    let mut private = Zeroizing::new(Vec::with_capacity(8 + fields_len + 4 + comment.len() + 7));
    let check = crypto::random::<4>()?;
    private.extend_from_slice(&check);
    private.extend_from_slice(&check);
    match (algorithm, secret) {
        (KeyAlgorithm::Ed25519, PlainPrivateKey::Fixed(secret)) => {
            private.extend_from_slice(public);
            private.extend_from_slice(&64u32.to_be_bytes());
            private.extend_from_slice(secret.as_slice());
            private.extend_from_slice(&public[public.len() - 32..]);
        }
        (KeyAlgorithm::EcdsaP256, PlainPrivateKey::Fixed(secret)) => {
            private.extend_from_slice(public);
            crypto::ssh_positive_mpint(&mut private, secret.as_slice());
        }
        (KeyAlgorithm::Rsa, PlainPrivateKey::Rsa(key)) => {
            crypto::ssh_string(&mut private, algorithm.name().as_bytes());
            private.extend_from_slice(&rsa::encode(key)?);
        }
        _ => return Err(KeyError::AlgorithmMismatch),
    }
    crypto::ssh_string(&mut private, comment.as_bytes());
    let padding = (8 - private.len() % 8) % 8;
    private.extend(1..=padding as u8);

    let mut raw = Zeroizing::new(Vec::with_capacity(HEADER.len() + 8 + public.len() + private.len()));
    raw.extend_from_slice(HEADER);
    crypto::ssh_string(&mut raw, public);
    crypto::ssh_string(&mut raw, &private);
    let mut encoded = Zeroizing::new(vec![0; raw.len().div_ceil(3) * 4]);
    STANDARD.encode_slice(&*raw, &mut encoded).map_err(|_| KeyError::Crypto)?;
    let size = BEGIN.len() + END.len() + 2 + encoded.len() + encoded.len().div_ceil(LINE_WIDTH);
    let mut text = Zeroizing::new(Vec::with_capacity(size));
    text.extend_from_slice(BEGIN.as_bytes());
    text.push(b'\n');
    for line in encoded.chunks(LINE_WIDTH) {
        text.extend_from_slice(line);
        text.push(b'\n');
    }
    text.extend_from_slice(END.as_bytes());
    text.push(b'\n');
    Ok(text)
}
