use std::{
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::Path,
};

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{
    SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use zeroize::Zeroizing;

use super::config::{AdminAccountConfig, AdminAuthError};

const KEY_LIMIT: usize = 4096;

pub(super) fn resolve(config: &AdminAccountConfig) -> Result<SigningKey, AdminAuthError> {
    if let Some(encoded) = &config.signing_key {
        if encoded.len() > KEY_LIMIT.div_ceil(3) * 4 {
            return Err(AdminAuthError::InvalidSigningKey);
        }
        let mut der = Zeroizing::new(Vec::with_capacity(KEY_LIMIT + 2));
        STANDARD.decode_vec(encoded.as_bytes(), &mut der)
            .map_err(|_| AdminAuthError::InvalidSigningKey)?;
        return parse(&der);
    }
    let path = config.default_key_path.as_deref().ok_or(AdminAuthError::InvalidConfig)?;
    load_or_create(path, getrandom::getrandom)
}

fn parse(der: &[u8]) -> Result<SigningKey, AdminAuthError> {
    if der.len() > KEY_LIMIT {
        return Err(AdminAuthError::InvalidSigningKey);
    }
    SigningKey::from_pkcs8_der(der).map_err(|_| AdminAuthError::InvalidSigningKey)
}

fn load(path: &Path) -> Result<Option<SigningKey>, AdminAuthError> {
    let unreadable = AdminAuthError::SigningKeyUnreadable;
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(unreadable),
        Ok(meta) if !meta.is_file() => return Err(AdminAuthError::InvalidSigningKey),
        Ok(_) => {}
    }
    let mut der = Zeroizing::new(Vec::with_capacity(KEY_LIMIT + 1));
    File::open(path).map_err(|_| unreadable)?
        .take((KEY_LIMIT + 1) as u64)
        .read_to_end(&mut der)
        .map_err(|_| unreadable)?;
    parse(&der).map(Some)
}

pub(super) fn load_or_create(
    path: &Path,
    random: impl Fn(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<SigningKey, AdminAuthError> {
    if let Some(key) = load(path)? {
        return Ok(key);
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    random(seed.as_mut()).map_err(|_| AdminAuthError::Unavailable)?;
    let key = SigningKey::from_bytes(&seed);
    let der = key.to_pkcs8_der().map_err(|_| AdminAuthError::InvalidSigningKey)?;
    let mut nonce = [0u8; 16];
    random(&mut nonce).map_err(|_| AdminAuthError::Unavailable)?;
    let temp = path.with_file_name(format!(".admin-signing-{:032x}.tmp", u128::from_ne_bytes(nonce)));

    // Publish only a complete file. A concurrent creator must never replace the winner.
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(|_| AdminAuthError::Unavailable)?;
    let result = (|| {
        file.write_all(der.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::hard_link(&temp, path)
    })();
    let _ = fs::remove_file(&temp);
    match result {
        Ok(()) => Ok(key),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            load(path)?.ok_or(AdminAuthError::SigningKeyUnreadable)
        }
        Err(_) => Err(AdminAuthError::Unavailable),
    }
}
