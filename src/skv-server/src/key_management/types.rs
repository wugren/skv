use super::memory::LockedMaster;
use std::{fmt, io};
use zeroize::Zeroizing;

pub(crate) type Result<T> = std::result::Result<T, KeyError>;
pub(super) const MAX_FILE: usize = 32 * 1024 * 1024;
pub(super) const MAX_KEYS: usize = 2_048;
pub(super) const MAX_TOMBSTONES: usize = 65_536;
pub(super) const MAX_ALIAS: usize = 256;
pub(crate) const MAX_COMMENT: usize = 4_096;
pub(crate) const MAX_PURPOSE: usize = 128;
pub(super) const MAX_SIGN: usize = 1024 * 1024;
pub(super) type Secret32 = Zeroizing<[u8; 32]>;
pub(super) enum PlainPrivateKey {
    Fixed(Secret32),
    Rsa(Box<::rsa::PrivateKey>),
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct KeyId(pub [u8; 16]);

impl KeyId {
    pub(crate) fn to_hex(self) -> String {
        use std::fmt::Write as _;
        let mut out = String::with_capacity(32);
        for byte in self.0 {
            let _ = write!(out, "{byte:02x}");
        }
        out
    }

    pub(crate) fn parse_hex(text: &str) -> Result<Self> {
        if text.len() != 32 || !text.is_ascii() {
            return Err(KeyError::InvalidInput);
        }
        let mut bytes = [0; 16];
        for (index, byte) in bytes.iter_mut().enumerate() {
            let pair = &text[index * 2..index * 2 + 2];
            if !pair.bytes().all(|value| value.is_ascii_hexdigit()) {
                return Err(KeyError::InvalidInput);
            }
            *byte = u8::from_str_radix(pair, 16).map_err(|_| KeyError::InvalidInput)?;
        }
        Ok(Self(bytes))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum KeyAlgorithm {
    Ed25519,
    EcdsaP256,
    Rsa,
}

impl KeyAlgorithm {
    pub(crate) const SUPPORTED: [Self; 3] = [Self::Ed25519, Self::EcdsaP256, Self::Rsa];

    pub(crate) fn parse(name: &str) -> Result<Self> {
        match name {
            "ssh-ed25519" => Ok(Self::Ed25519),
            "ecdsa-sha2-nistp256" => Ok(Self::EcdsaP256),
            "ssh-rsa" => Ok(Self::Rsa),
            _ => Err(KeyError::InvalidInput),
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Ed25519 => "ssh-ed25519",
            Self::EcdsaP256 => "ecdsa-sha2-nistp256",
            Self::Rsa => "ssh-rsa",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum SshSignatureAlgorithm {
    Ed25519,
    EcdsaP256,
    RsaSha256,
    RsaSha512,
}

impl SshSignatureAlgorithm {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::RsaSha256 => "rsa-sha2-256",
            Self::RsaSha512 => "rsa-sha2-512",
            Self::Ed25519 | Self::EcdsaP256 => self.key_algorithm().name(),
        }
    }

    pub(crate) fn key_algorithm(self) -> KeyAlgorithm {
        match self {
            Self::Ed25519 => KeyAlgorithm::Ed25519,
            Self::EcdsaP256 => KeyAlgorithm::EcdsaP256,
            Self::RsaSha256 | Self::RsaSha512 => KeyAlgorithm::Rsa,
        }
    }

    pub(crate) fn for_key(algorithm: KeyAlgorithm) -> Self {
        match algorithm {
            KeyAlgorithm::Ed25519 => Self::Ed25519,
            KeyAlgorithm::EcdsaP256 => Self::EcdsaP256,
            KeyAlgorithm::Rsa => Self::RsaSha512,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct SshSignature(pub Vec<u8>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct KeyInfo {
    pub id: KeyId,
    pub algorithm: KeyAlgorithm,
    pub public_key: Vec<u8>,
    pub fingerprint: String,
    pub alias: String,
    pub comment: Option<String>,
    pub purpose: Option<String>,
    pub created: u64,
    pub expires: Option<u64>,
}

pub(crate) struct NewKeyMetadata {
    pub alias: String,
    pub comment: Option<String>,
}

pub(crate) struct NewManagedKeyMetadata {
    pub comment: Option<String>,
    pub purpose: Option<String>,
    pub expires: Option<u64>,
}

#[derive(Default)]
pub(crate) struct KeyConfigPatch {
    pub alias: Option<String>,
    pub comment: CommentPatch,
}

#[derive(Default)]
pub(crate) enum CommentPatch {
    #[default]
    Keep,
    Set(String),
    Clear,
}

pub(crate) enum LoadMode {
    OpenExisting,
    InitializeNew,
}

pub(crate) enum ExportSelection {
    All,
    Ids(Vec<KeyId>),
}

pub(crate) struct LocalSecret(pub(super) Zeroizing<Vec<u8>>);

impl LocalSecret {
    pub(crate) fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }
}

#[derive(Debug)]
pub(crate) enum KeyError {
    InvalidInput,
    InvalidFormat,
    InvalidCredential,
    TooLarge,
    NotFound,
    AlreadyExists,
    Conflict,
    AlgorithmMismatch,
    Expired,
    VaultBusy,
    MemoryProtection,
    UnsupportedStorage,
    RecoveryRequired,
    CommitUncertain,
    Crypto,
    Io(io::ErrorKind),
}

impl From<io::Error> for KeyError {
    fn from(value: io::Error) -> Self {
        Self::Io(value.kind())
    }
}

impl fmt::Display for KeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(kind) => write!(f, "vault I/O: {kind}"),
            error => write!(f, "{error:?}"),
        }
    }
}

impl std::error::Error for KeyError {}

#[derive(Clone)]
pub(super) struct SealedKeyEntry {
    pub id: KeyId,
    pub algo: KeyAlgorithm,
    pub public: Vec<u8>,
    pub wrapped: Vec<u8>,
    pub sealed: Vec<u8>,
    pub created: u64,
    pub alias: String,
    pub comment: Option<String>,
    pub purpose: Option<String>,
    pub expires: Option<u64>,
}

#[derive(Clone, Default)]
pub(super) struct VaultSnapshot {
    pub entries: Vec<SealedKeyEntry>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct RevocationTombstone {
    pub id: KeyId,
    pub fingerprint: [u8; 32],
}

#[derive(Clone, Default)]
pub(super) struct VaultGuard {
    pub revoked: Vec<RevocationTombstone>,
}

pub(super) struct VaultSecrets {
    pub master: LockedMaster,
}

pub(super) fn validate_metadata(alias: &str, comment: Option<&str>) -> Result<()> {
    if alias.trim().is_empty()
        || alias.len() > MAX_ALIAS
        || alias.chars().any(char::is_control)
        || comment.is_some_and(|text| text.len() > MAX_COMMENT || text.contains('\0'))
    {
        return Err(KeyError::InvalidInput);
    }
    Ok(())
}

pub(super) fn validate_purpose(purpose: Option<&str>) -> Result<()> {
    if purpose.is_some_and(|text| {
        text.len() > MAX_PURPOSE || text.chars().any(char::is_control)
    }) {
        return Err(KeyError::InvalidInput);
    }
    Ok(())
}
