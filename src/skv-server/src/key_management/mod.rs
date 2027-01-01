//! Loaded, process-local SSH signing-key store. Not an authorization boundary
//! for network callers; only a future trusted service entry may call it.

mod codec;
mod crypto;
mod memory;
mod openssh;
mod rsa;
mod session;
pub(crate) mod storage;
mod types;

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
use storage::AtomicVaultStorage;
use types::{
    MAX_KEYS, MAX_SIGN, MAX_TOMBSTONES, RevocationTombstone, SealedKeyEntry, VaultGuard, VaultSecrets,
    VaultSnapshot, validate_metadata, validate_purpose,
};

pub(crate) use crypto::KdfParams;
pub(crate) use session::{VaultAccessError, VaultSession, VaultState, VaultUnlockError, VaultUnlockOperation};
pub(crate) use types::{
    CommentPatch, ExportSelection, KeyAlgorithm, KeyConfigPatch, KeyError, KeyId, KeyInfo,
    LoadMode, LocalSecret, MAX_COMMENT, MAX_PURPOSE, NewKeyMetadata, NewManagedKeyMetadata, Result,
    SshSignature, SshSignatureAlgorithm,
};

pub(crate) struct KeyStore {
    storage: Option<AtomicVaultStorage>,
    pending_path: Option<PathBuf>,
    secrets: VaultSecrets,
    prefix: Vec<u8>,
    snapshot: VaultSnapshot,
    guard: VaultGuard,
    available: bool,
}

impl KeyStore {
    pub(crate) fn load_local_keys(path: &Path, mode: LoadMode, passphrase: LocalSecret) -> Result<Self> {
        let storage = AtomicVaultStorage::open(path)?;
        let (vault, guard) = match mode {
            LoadMode::OpenExisting => {
                let loaded = storage.load(&passphrase.0)?.ok_or(KeyError::NotFound)?;
                (loaded.vault, loaded.guard)
            }
            LoadMode::InitializeNew => {
                storage.require_new()?;
                let initialized = codec::initialize(&passphrase.0, KdfParams::default())?;
                let master = &initialized.secrets.master;
                let guard = VaultGuard::default();
                let vault_file = codec::encode_vault(&initialized.prefix, master, &initialized.snapshot)?;
                let guard_file = codec::encode_guard(&guard, master)?;
                storage.commit(master, &vault_file, &guard_file)?;
                (initialized, guard)
            }
        };
        Ok(Self {
            storage: Some(storage),
            pending_path: None,
            secrets: vault.secrets,
            prefix: vault.prefix,
            snapshot: vault.snapshot,
            guard,
            available: true,
        })
    }

    pub(crate) fn open_local(path: &Path, passphrase: LocalSecret) -> Result<Self> {
        let storage = AtomicVaultStorage::open(path)?;
        let loaded = storage.load(&passphrase.0)?.ok_or(KeyError::NotFound)?;
        Ok(Self {
            storage: Some(storage),
            pending_path: None,
            secrets: loaded.vault.secrets,
            prefix: loaded.vault.prefix,
            snapshot: loaded.vault.snapshot,
            guard: loaded.guard,
            available: true,
        })
    }

    pub(crate) fn initialize_deferred(
        path: &Path,
        passphrase: LocalSecret,
        kdf: KdfParams,
    ) -> Result<Self> {
        if path.file_name().and_then(|s| s.to_str()) != Some("vault.skv") {
            return Err(KeyError::InvalidInput);
        }
        let initialized = codec::initialize(&passphrase.0, kdf)?;
        Ok(Self {
            storage: None,
            pending_path: Some(path.to_path_buf()),
            secrets: initialized.secrets,
            prefix: initialized.prefix,
            snapshot: initialized.snapshot,
            guard: VaultGuard::default(),
            available: true,
        })
    }

    pub(crate) fn create_key(&mut self, algorithm: KeyAlgorithm, metadata: NewKeyMetadata) -> Result<KeyInfo> {
        let id = KeyId(crypto::random()?);
        let managed = NewManagedKeyMetadata { comment: metadata.comment, purpose: None, expires: None };
        self.insert_key(algorithm, id, metadata.alias, managed, None)
    }

    pub(crate) fn create_managed_key(
        &mut self,
        algorithm: KeyAlgorithm,
        metadata: NewManagedKeyMetadata,
    ) -> Result<KeyInfo> {
        self.insert_managed_key(algorithm, metadata, None)
    }

    pub(crate) fn import_managed_key(
        &mut self,
        bytes: &[u8],
        metadata: NewManagedKeyMetadata,
    ) -> Result<KeyInfo> {
        self.check_available()?;
        let (algorithm, secret) = openssh::parse(bytes)?;
        self.insert_managed_key(algorithm, metadata, Some(secret))
    }

    pub(crate) fn private_openssh(&self, id: KeyId) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.check_available()?;
        let entry = self.find(id)?;
        let secret = codec::open_private(entry, &self.secrets.master)?;
        openssh::encode(entry.algo, &secret, &entry.public, entry.comment.as_deref().unwrap_or_default())
    }

    fn insert_managed_key(
        &mut self,
        algorithm: KeyAlgorithm,
        metadata: NewManagedKeyMetadata,
        imported: Option<types::PlainPrivateKey>,
    ) -> Result<KeyInfo> {
        for _ in 0..3 {
            let id = KeyId(crypto::random()?);
            let alias = format!("key-{}", id.to_hex());
            if self.snapshot.entries.iter().any(|entry| entry.id == id || entry.alias == alias) {
                continue;
            }
            return self.insert_key(algorithm, id, alias, metadata, imported);
        }
        Err(KeyError::Conflict)
    }

    fn insert_key(
        &mut self,
        algorithm: KeyAlgorithm,
        id: KeyId,
        alias: String,
        metadata: NewManagedKeyMetadata,
        imported: Option<types::PlainPrivateKey>,
    ) -> Result<KeyInfo> {
        self.check_available()?;
        let NewManagedKeyMetadata { comment, purpose, expires } = metadata;
        validate_metadata(&alias, comment.as_deref())?;
        validate_purpose(purpose.as_deref())?;
        if self.snapshot.entries.len() >= MAX_KEYS
            || self.guard.revoked.len() + self.snapshot.entries.len() >= MAX_TOMBSTONES
        {
            return Err(KeyError::TooLarge);
        }
        if self.snapshot.entries.iter().any(|entry| entry.alias == alias || entry.id == id) {
            return Err(KeyError::Conflict);
        }
        let secret = match imported {
            Some(secret) => secret,
            None => crypto::make_private(algorithm)?,
        };
        let mut entry = SealedKeyEntry {
            id,
            algo: algorithm,
            public: crypto::public_blob(algorithm, &secret)?,
            wrapped: Vec::new(),
            sealed: Vec::new(),
            created: SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| KeyError::InvalidInput)?.as_secs(),
            alias,
            comment,
            purpose,
            expires,
        };
        codec::seal(&mut entry, &self.secrets.master, &secret)?;
        drop(secret);
        let info = summary(&entry);
        let mut candidate = self.snapshot.clone();
        candidate.entries.push(entry);
        self.commit(candidate, self.guard.clone())?;
        Ok(info)
    }

    pub(crate) fn delete_key(&mut self, id: KeyId) -> Result<()> {
        self.check_available()?;
        let mut candidate = self.snapshot.clone();
        let index = candidate.entries.iter().position(|entry| entry.id == id).ok_or(KeyError::NotFound)?;
        let entry = candidate.entries.remove(index);
        let mut guard = self.guard.clone();
        let position = guard.revoked.binary_search_by_key(&id, |t| t.id)
            .err().ok_or(KeyError::RecoveryRequired)?;
        guard.revoked.insert(position, RevocationTombstone { id, fingerprint: crypto::digest(&entry.public) });
        self.commit(candidate, guard)
    }

    pub(crate) fn sign(
        &self,
        id: KeyId,
        algorithm: SshSignatureAlgorithm,
        data: &[u8],
    ) -> Result<SshSignature> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| KeyError::InvalidInput)?
            .as_secs();
        self.sign_at(id, algorithm, data, now)
    }

    pub(crate) fn sign_at(
        &self,
        id: KeyId,
        algorithm: SshSignatureAlgorithm,
        data: &[u8],
        now_secs: u64,
    ) -> Result<SshSignature> {
        self.check_available()?;
        if data.len() > MAX_SIGN { return Err(KeyError::TooLarge); }
        let entry = self.find(id)?;
        if entry.expires.is_some_and(|deadline| now_secs >= deadline) {
            return Err(KeyError::Expired);
        }
        if entry.algo != algorithm.key_algorithm() { return Err(KeyError::AlgorithmMismatch); }
        let secret = codec::open_private(entry, &self.secrets.master)?;
        crypto::ssh_sign(algorithm, &secret, data)
    }

    pub(crate) fn export_keys(&self, selection: ExportSelection, passphrase: LocalSecret) -> Result<Vec<u8>> {
        self.export_keys_with_kdf(selection, passphrase, KdfParams::default())
    }

    pub(crate) fn export_keys_with_kdf(
        &self,
        selection: ExportSelection,
        passphrase: LocalSecret,
        kdf: KdfParams,
    ) -> Result<Vec<u8>> {
        self.check_available()?;
        let entries: Vec<_> = match selection {
            ExportSelection::All => self.snapshot.entries.iter().collect(),
            ExportSelection::Ids(ids) => {
                if ids.len() > MAX_KEYS { return Err(KeyError::TooLarge); }
                let mut unique = HashSet::new();
                ids.into_iter().map(|id| {
                    if !unique.insert(id) { return Err(KeyError::InvalidInput); }
                    self.find(id)
                }).collect::<Result<_>>()?
            }
        };
        if entries.is_empty() { return Err(KeyError::InvalidInput); }
        codec::encode_bundle(&entries, &self.secrets.master, &passphrase.0, kdf)
    }

    pub(crate) fn import_keys(&mut self, source: &Path, passphrase: LocalSecret) -> Result<Vec<KeyInfo>> {
        self.check_available()?;
        let bytes = AtomicVaultStorage::read_bundle(source)?;
        self.import_bundle_bytes(&bytes, passphrase)
    }

    pub(crate) fn import_bundle_bytes(&mut self, bytes: &[u8], passphrase: LocalSecret) -> Result<Vec<KeyInfo>> {
        self.check_available()?;
        if bytes.len() > types::MAX_FILE { return Err(KeyError::TooLarge); }
        let bundle = codec::decode_bundle(bytes, &passphrase.0)?;
        let missing = self.missing_entries(&bundle.snapshot.entries)?;
        if missing.is_empty() {
            return Ok(Vec::new());
        }
        let mut candidate = self.snapshot.clone();
        let mut imported = Vec::with_capacity(missing.len());
        for entry in missing {
            candidate.entries.push(codec::rewrap(entry, &bundle.transport, &self.secrets.master)?);
            imported.push(summary(entry));
        }
        self.commit(candidate, self.guard.clone())?;
        Ok(imported)
    }

    fn missing_entries<'a>(&self, entries: &'a [SealedKeyEntry]) -> Result<Vec<&'a SealedKeyEntry>> {
        let local = &self.snapshot.entries;
        let by_public: HashMap<_, _> = local.iter().map(|key| (key.public.as_slice(), key)).collect();
        let mut missing = Vec::new();
        for entry in entries {
            let Some(existing) = by_public.get(entry.public.as_slice()) else {
                missing.push(entry);
                continue;
            };
            // Skipped entries never reach commit. A different ID or alias must
            // not refer to another key, including an ID that was revoked.
            if entry.id != existing.id
                && (self.guard.revoked.binary_search_by_key(&entry.id, |t| t.id).is_ok()
                    || local.iter().any(|key| key.id == entry.id))
            {
                return Err(KeyError::Conflict);
            }
            if entry.alias != existing.alias && local.iter().any(|key| key.alias == entry.alias) {
                return Err(KeyError::Conflict);
            }
        }
        if local.len() + missing.len() > MAX_KEYS {
            return Err(KeyError::TooLarge);
        }
        Ok(missing)
    }

    pub(crate) fn list_keys(&self) -> Result<Vec<KeyInfo>> {
        self.check_available()?;
        Ok(self.snapshot.entries.iter().map(summary).collect())
    }

    pub(crate) fn get_key(&self, id: KeyId) -> Result<KeyInfo> {
        self.check_available()?;
        self.find(id).map(summary)
    }

    pub(crate) fn update_key_config(&mut self, id: KeyId, patch: KeyConfigPatch) -> Result<KeyInfo> {
        self.check_available()?;
        let old = self.find(id)?;
        let alias = patch.alias.unwrap_or_else(|| old.alias.clone());
        let comment = match patch.comment {
            CommentPatch::Keep => old.comment.clone(),
            CommentPatch::Set(text) => Some(text),
            CommentPatch::Clear => None,
        };
        validate_metadata(&alias, comment.as_deref())?;
        if old.alias == alias && old.comment == comment { return Ok(summary(old)); }
        let mut candidate = self.snapshot.clone();
        let entry = candidate.entries.iter_mut().find(|entry| entry.id == id).ok_or(KeyError::NotFound)?;
        entry.alias = alias;
        entry.comment = comment;
        let info = summary(entry);
        self.commit(candidate, self.guard.clone())?;
        Ok(info)
    }

    fn find(&self, id: KeyId) -> Result<&SealedKeyEntry> {
        self.snapshot.entries.iter().find(|entry| entry.id == id).ok_or(KeyError::NotFound)
    }

    fn check_available(&self) -> Result<()> {
        if !self.available { return Err(KeyError::RecoveryRequired); }
        Ok(())
    }

    fn commit(&mut self, candidate: VaultSnapshot, guard: VaultGuard) -> Result<()> {
        if guard.revoked.len().saturating_add(candidate.entries.len()) > MAX_TOMBSTONES {
            return Err(KeyError::TooLarge);
        }
        codec::validate_uniqueness(&candidate.entries)?;
        let fingerprints: HashSet<_> = guard.revoked.iter().map(|record| record.fingerprint).collect();
        for entry in &candidate.entries {
            if guard.revoked.binary_search_by_key(&entry.id, |record| record.id).is_ok()
                || fingerprints.contains(&crypto::digest(&entry.public))
            {
                return Err(KeyError::Conflict);
            }
        }
        let master = &self.secrets.master;
        let vault_file = codec::encode_vault(&self.prefix, master, &candidate)?;
        let guard_file = codec::encode_guard(&guard, master)?;
        let persisted = if let Some(storage) = &self.storage {
            storage.commit(master, &vault_file, &guard_file)
        } else if let Some(path) = self.pending_path.clone() {
            storage::prepare_parent(&path).and_then(|()| {
                let storage = AtomicVaultStorage::open(&path)?;
                storage.require_new()?;
                storage.commit(master, &vault_file, &guard_file)?;
                self.storage = Some(storage);
                self.pending_path = None;
                Ok(())
            })
        } else {
            Err(KeyError::RecoveryRequired)
        };
        if let Err(error) = persisted {
            if matches!(error, KeyError::CommitUncertain | KeyError::RecoveryRequired) {
                self.available = false;
            }
            return Err(error);
        }
        self.snapshot = candidate;
        self.guard = guard;
        Ok(())
    }
}

fn summary(entry: &SealedKeyEntry) -> KeyInfo {
    let hash = crypto::digest(&entry.public);
    KeyInfo {
        id: entry.id,
        algorithm: entry.algo,
        public_key: entry.public.clone(),
        fingerprint: format!("SHA256:{}", STANDARD_NO_PAD.encode(hash)),
        alias: entry.alias.clone(),
        comment: entry.comment.clone(),
        purpose: entry.purpose.clone(),
        created: entry.created,
        expires: entry.expires,
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
