//! Local conversion for the console's one-shot import worker.
use ssh_key::{
    Cipher, EcdsaCurve, Kdf, LineEnding, PrivateKey,
    encoding::{Encode, MpintRef},
    public::KeyData,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

const MAX_BYTES: usize = 16 * 1024;
// Bound CPU work requested by the file before starting password derivation.
const MAX_ROUNDS: u32 = 256;

fn encrypted_key(input: Vec<u8>) -> Result<PrivateKey, JsValue> {
    let input = Zeroizing::new(input);
    if input.len() > MAX_BYTES {
        return Err(JsValue::NULL);
    }
    let key = PrivateKey::from_openssh(&*input).map_err(|_| JsValue::NULL)?;
    let supported = match key.public_key().key_data() {
        KeyData::Ed25519(_) => true,
        KeyData::Ecdsa(point) => point.curve() == EcdsaCurve::NistP256,
        KeyData::Rsa(rsa) => {
            matches!(rsa.key_size(), 2048 | 3072 | 4096)
                && rsa.n().as_bytes().first().is_some_and(|b| *b >= 0x80)
        }
        _ => false,
    };
    if !supported
        || key.cipher() != Cipher::Aes256Ctr
        || !matches!(key.kdf(), Kdf::Bcrypt { rounds: 1..=MAX_ROUNDS, salt } if !salt.is_empty())
    {
        return Err(JsValue::from_str("unsupported"));
    }
    Ok(key)
}

#[wasm_bindgen(js_name = supportedOpenSsh)]
pub fn supported_openssh(input: Vec<u8>) -> bool {
    encrypted_key(input).is_ok()
}

fn encode_plain(key: PrivateKey) -> ssh_key::Result<Zeroizing<String>> {
    let Some(pair) = key.key_data().ecdsa() else {
        return key.to_openssh(LineEnding::LF);
    };
    // ssh-key 0.7 encodes a short scalar at fixed width. Keep the original
    // header, checkints and public point, but emit a minimal positive mpint.
    let scalar = pair.private_key_bytes();
    if !matches!(scalar, [0, 0..=0x7f, ..]) {
        return key.to_openssh(LineEnding::LF);
    }
    let mut raw = key.to_bytes()?;
    let unpadded = 8 + key.key_data().encoded_len()? + key.comment().encoded_len()?;
    let start = raw.len() - unpadded - Cipher::None.padding_len(unpadded);
    raw.truncate(start + 8 + key.public_key().key_data().encoded_len()?);
    MpintRef::from_bytes(scalar)?.encode(&mut *raw)?;
    key.comment().encode(&mut *raw)?;
    let padding = Cipher::None.padding_len(raw.len() - start);
    raw.extend(1..=padding as u8);
    let len = (raw.len() - start) as u32;
    raw[start - 4..start].copy_from_slice(&len.to_be_bytes());
    let pem = pem_rfc7468::encode_string("OPENSSH PRIVATE KEY", LineEnding::LF, &raw)?;
    Ok(Zeroizing::new(pem))
}

#[wasm_bindgen(js_name = decryptOpenSsh)]
pub fn decrypt_openssh(input: Vec<u8>, password: Vec<u8>) -> Result<JsValue, JsValue> {
    let password = Zeroizing::new(password);
    let key = encrypted_key(input)?;
    if password.is_empty() {
        return Err(JsValue::NULL);
    }
    let plain = key
        .decrypt(&*password)
        .and_then(encode_plain)
        .map_err(|_| JsValue::NULL)?;
    super::copy_plaintext(plain.as_bytes())
}
