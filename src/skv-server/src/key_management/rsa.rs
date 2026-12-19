//! Two-prime OpenSSH RSA keys. The encrypted payload holds the same six
//! canonical mpints as the private record, without its name or comment.
use super::{crypto, openssh, types::*};
use ::rsa::{
    BoxedUint, Generate, PrivateKey,
    sha2::{Sha256, Sha512},
    traits::{PrivateKeyParts, PublicKeyParts},
};
use crypto_primes::{Flavor, is_prime};
use zeroize::Zeroizing;

const MAX_MODULUS: usize = 4096 / 8;
const MAX_EXPONENT: usize = 5; // rsa::PublicKey accepts up to 33 bits.
// Include each SSH length and a possible positive sign byte.
pub(super) const MAX_PUBLIC: usize = 11 + 2 * 5 + MAX_MODULUS + MAX_EXPONENT;
pub(super) const MAX_PRIVATE: usize = 6 * 5 + 2 * MAX_MODULUS + MAX_EXPONENT + 3 * (MAX_MODULUS / 2);

pub(super) fn generate() -> Result<PlainPrivateKey> {
    const { assert!(PrivateKey::DEFAULT_BITS == 3072) };
    let key = PrivateKey::try_generate().map_err(|_| KeyError::Crypto)?;
    Ok(PlainPrivateKey::Rsa(Box::new(key)))
}

fn uint(bytes: &[u8], width: usize) -> Result<BoxedUint> {
    if bytes.len() > width {
        return Err(KeyError::InvalidFormat);
    }
    BoxedUint::from_be_slice(bytes, (width * 8) as u32).map_err(|_| KeyError::InvalidFormat)
}

pub(super) fn parse(fields: &mut &[u8]) -> Result<PlainPrivateKey> {
    let n = openssh::positive_mpint(fields)?;
    let width = n.len();
    if !matches!(width, 256 | 384 | 512) || n[0] & 0x80 == 0 {
        return Err(KeyError::InvalidFormat);
    }
    let e = openssh::positive_mpint(fields)?;
    let d = openssh::positive_mpint(fields)?;
    let iqmp = openssh::positive_mpint(fields)?;
    let p = openssh::positive_mpint(fields)?;
    let q = openssh::positive_mpint(fields)?;
    // Match the library's two-prime width policy. Bound every component
    // before allocating integers or doing private-key validation.
    if e.len() > MAX_EXPONENT || d.len() > width || iqmp.len() > width / 2
        || p.len() != width / 2 || q.len() != width / 2
    {
        return Err(KeyError::InvalidFormat);
    }
    let key = PrivateKey::from_components(
        uint(n, width)?, uint(e, MAX_EXPONENT)?, uint(d, width)?,
        vec![uint(p, width / 2)?, uint(q, width / 2)?],
    ).map_err(|_| KeyError::InvalidFormat)?;
    let coefficient = Zeroizing::new(key.crt_coefficient().ok_or(KeyError::InvalidFormat)?);
    let supplied = Zeroizing::new(uint(iqmp, width / 2)?);
    if coefficient != supplied {
        return Err(KeyError::InvalidFormat);
    }
    Ok(PlainPrivateKey::Rsa(Box::new(key)))
}

// Run at import and load boundaries, never on each signing operation.
pub(super) fn validate_primes(key: &PrivateKey) -> Result<()> {
    if !key.primes().iter().all(|p| is_prime(Flavor::Any, p.as_ref())) {
        return Err(KeyError::InvalidFormat);
    }
    Ok(())
}

pub(super) fn append_public(blob: &mut Vec<u8>, key: &PrivateKey) {
    crypto::ssh_positive_mpint(blob, &key.e_bytes());
    crypto::ssh_positive_mpint(blob, &key.n_bytes());
}

pub(super) fn encode(key: &PrivateKey) -> Result<Zeroizing<Vec<u8>>> {
    let mut fields = Zeroizing::new(Vec::with_capacity(MAX_PRIVATE));
    let [p, q] = key.primes() else { return Err(KeyError::InvalidFormat); };
    let coefficient = Zeroizing::new(key.crt_coefficient().ok_or(KeyError::InvalidFormat)?);
    crypto::ssh_positive_mpint(&mut fields, &key.n_bytes());
    crypto::ssh_positive_mpint(&mut fields, &key.e_bytes());
    for value in [key.d(), &*coefficient, p.as_ref(), q.as_ref()] {
        let bytes = Zeroizing::new(value.to_be_bytes());
        crypto::ssh_positive_mpint(&mut fields, &bytes);
    }
    Ok(fields)
}

pub(super) fn sign(algo: SshSignatureAlgorithm, key: &PrivateKey, data: &[u8]) -> Result<Vec<u8>> {
    // As with try_generate, rsa's getrandom feature supplies the OS RNG
    // for this operation (blinding), propagating failures to the caller.
    match algo {
        SshSignatureAlgorithm::RsaSha256 => key.pkcs1v15_sign::<Sha256>(data),
        SshSignatureAlgorithm::RsaSha512 => key.pkcs1v15_sign::<Sha512>(data),
        _ => return Err(KeyError::AlgorithmMismatch),
    }.map_err(|_| KeyError::Crypto)
}
