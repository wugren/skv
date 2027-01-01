use super::{codec, crypto as c, types::*};
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    path::Path,
};

const TARGETS: [(&str, &str); 2] = [
    ("vault.guard", ".vault.guard.stage"),
    ("vault.skv", ".vault.skv.stage"),
];
const INTENT: &str = "vault.txn";
const INTENT_STAGE: &str = ".vault.txn.stage";
const INTENT_SIZE: usize = 5 + 16 + 2 * (1 + 32 + 32) + 32;

type FileHash = [u8; 32];

#[derive(Clone, Copy)]
struct Replacement {
    old: Option<FileHash>,
    new: FileHash,
}

struct CommitIntent {
    id: [u8; 16],
    replacements: [Replacement; 2],
}

impl CommitIntent {
    fn encode(&self, master: &[u8; 32]) -> Vec<u8> {
        let mut bytes = b"SKVT\x01".to_vec();
        bytes.extend_from_slice(&self.id);
        for change in self.replacements {
            bytes.push(u8::from(change.old.is_some()));
            bytes.extend_from_slice(&change.old.unwrap_or([0; 32]));
            bytes.extend_from_slice(&change.new);
        }
        let tag = c::mac(&c::domain_key(master, b"vault-txn-v1"), &bytes);
        bytes.extend_from_slice(&tag);
        bytes
    }

    fn decode(raw: &[u8], master: &[u8; 32]) -> Result<Self> {
        if raw.len() != INTENT_SIZE || !raw.starts_with(b"SKVT\x01") {
            return Err(KeyError::RecoveryRequired);
        }
        let (body, tag) = raw.split_at(INTENT_SIZE - 32);
        if !c::verify_mac(&c::domain_key(master, b"vault-txn-v1"), body, tag) {
            return Err(KeyError::RecoveryRequired);
        }
        let mut replacements = [Replacement { old: None, new: [0; 32] }; 2];
        for (part, change) in body[21..].chunks_exact(65).zip(&mut replacements) {
            let old_hash = part[1..33].try_into().map_err(|_| KeyError::RecoveryRequired)?;
            change.old = match part[0] {
                0 if old_hash == [0; 32] => None,
                1 => Some(old_hash),
                _ => return Err(KeyError::RecoveryRequired),
            };
            change.new = part[33..65].try_into().map_err(|_| KeyError::RecoveryRequired)?;
        }
        Ok(Self {
            id: body[5..21].try_into().map_err(|_| KeyError::RecoveryRequired)?,
            replacements,
        })
    }
}

pub(super) struct LoadedFiles {
    pub vault: codec::OpenedVault,
    pub guard: VaultGuard,
}

struct VaultFileLock(File);

pub(super) struct AtomicVaultStorage {
    directory: File,
    _lock: VaultFileLock,
}

#[derive(Clone, Copy)]
enum Mode { Read, Lock, New }

#[cfg_attr(target_os = "linux", path = "storage/linux.rs")]
#[cfg_attr(target_os = "macos", path = "storage/macos.rs")]
#[cfg_attr(windows, path = "storage/windows.rs")]
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod platform;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
mod platform {
    use super::*;
    pub(super) fn prepare(_: &Path) -> Result<()> { Err(KeyError::UnsupportedStorage) }
    pub(super) fn directory(_: &Path) -> Result<File> { Err(KeyError::UnsupportedStorage) }
    pub(super) fn open(_: &File, _: &str, _: Mode) -> Result<File> { Err(KeyError::UnsupportedStorage) }
    pub(super) fn bundle(path: &Path) -> Result<File> { Ok(File::open(path)?) }
    pub(super) fn remove(_: &File, _: &str) -> Result<()> { Err(KeyError::UnsupportedStorage) }
    pub(super) fn install(_: &File, _: &str, _: &str, _: bool) -> Result<()> { Err(KeyError::UnsupportedStorage) }
    pub(super) fn sync(_: &File) -> Result<()> { Err(KeyError::UnsupportedStorage) }
    pub(super) fn flush(_: &File) -> Result<()> { Err(KeyError::UnsupportedStorage) }
}

fn parent_of(path: &Path) -> Result<&Path> {
    if path.file_name().and_then(|s| s.to_str()) != Some("vault.skv") {
        return Err(KeyError::InvalidInput);
    }
    Ok(path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new(".")))
}

pub(super) fn prepare_parent(path: &Path) -> Result<()> {
    platform::prepare(parent_of(path)?)
}

/// Copy an opaque, quiescent Vault with its original recovery intent. Use
/// the platform file backend so Windows ACLs survive the layout upgrade.
pub(crate) fn snapshot(source: &Path, dest: &Path) -> Result<()> {
    let from = AtomicVaultStorage::open(source)?;
    prepare_parent(dest)?;
    let to = AtomicVaultStorage::open(dest)?;
    to.require_new()?;
    let intent = from.read(INTENT, INTENT_SIZE)?;
    let [guard, vault] = from.current()?;
    if intent.is_none() && (guard.is_none() || vault.is_none()) {
        return Err(KeyError::RecoveryRequired);
    }
    for (name, content) in [(TARGETS[0].0, guard), (TARGETS[1].0, vault), (INTENT, intent)] {
        if let Some(bytes) = content { to.write_new(name, &bytes)?; }
    }
    for (_, stage) in TARGETS {
        if let Some(bytes) = from.read(stage, MAX_FILE)? { to.write_new(stage, &bytes)?; }
    }
    to.sync_directory()
}

pub(crate) fn private_dir(path: &Path) -> Result<()> {
    platform::prepare(path)?;
    #[cfg(not(target_os="linux"))]
    platform::directory(path)?;
    #[cfg(target_os="linux")]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = path.symlink_metadata()?;
        if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(KeyError::InvalidInput);
        }
    }
    Ok(())
}

impl AtomicVaultStorage {
    pub(super) fn open(path: &Path) -> Result<Self> {
        let directory = platform::directory(parent_of(path)?)?;
        let lock = platform::open(&directory, "vault.lock", Mode::Lock)?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(KeyError::VaultBusy),
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        }
        Ok(Self { directory, _lock: VaultFileLock(lock) })
    }

    fn read(&self, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
        match platform::open(&self.directory, name, Mode::Read) {
            Ok(file) => Self::read_limited(file, max).map(Some),
            Err(KeyError::Io(io::ErrorKind::NotFound)) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn read_limited(file: File, max: usize) -> Result<Vec<u8>> {
        let meta = file.metadata()?;
        if !meta.is_file() { return Err(KeyError::InvalidFormat); }
        if meta.len() > max as u64 { return Err(KeyError::TooLarge); }
        let mut bytes = Vec::new();
        file.take(max as u64 + 1).read_to_end(&mut bytes)?;
        if bytes.len() > max { return Err(KeyError::TooLarge); }
        Ok(bytes)
    }

    pub(super) fn read_bundle(path: &Path) -> Result<Vec<u8>> {
        Self::read_limited(platform::bundle(path)?, MAX_FILE)
    }

    fn write_new(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let mut file = platform::open(&self.directory, name, Mode::New)?;
        file.write_all(bytes)?;
        platform::flush(&file)
    }

    fn remove_if_exists(&self, name: &str) -> Result<()> {
        platform::remove(&self.directory, name)
    }

    fn sync_directory(&self) -> Result<()> {
        platform::sync(&self.directory)
    }

    fn remove_staging(&self) -> Result<()> {
        self.remove_if_exists(INTENT_STAGE)?;
        for (_, stage) in TARGETS { self.remove_if_exists(stage)?; }
        self.sync_directory()
    }

    fn current(&self) -> Result<[Option<Vec<u8>>; 2]> {
        Ok([self.read(TARGETS[0].0, MAX_FILE)?, self.read(TARGETS[1].0, MAX_FILE)?])
    }

    pub(super) fn require_new(&self) -> Result<()> {
        for name in [INTENT, TARGETS[0].0, TARGETS[1].0] {
            match platform::open(&self.directory, name, Mode::Read) {
                Ok(_) if name == INTENT => return Err(KeyError::RecoveryRequired),
                Ok(_) => return Err(KeyError::AlreadyExists),
                Err(KeyError::Io(io::ErrorKind::NotFound)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(super) fn load(&self, pass: &[u8]) -> Result<Option<LoadedFiles>> {
        if let Some(raw) = self.read(INTENT, INTENT_SIZE).map_err(|_| KeyError::RecoveryRequired)? {
            return self.recover(&raw, pass).map(Some);
        }
        let [guard, vault] = self.current()?;
        match (vault, guard) {
            (None, None) => Ok(None),
            (Some(vault), Some(guard)) => {
                let vault = codec::open_vault(&vault, pass)?;
                let guard = codec::decode_guard(&guard, &vault.secrets.master, &vault.snapshot)?;
                Ok(Some(LoadedFiles { vault, guard }))
            }
            _ => Err(KeyError::RecoveryRequired),
        }
    }

    fn prepare(&self, master: &[u8; 32], vault: &[u8], guard: &[u8]) -> Result<CommitIntent> {
        self.remove_staging()?;
        let current = self.current()?;
        if current[0].is_some() != current[1].is_some() {
            return Err(KeyError::RecoveryRequired);
        }
        let new = [guard, vault];
        let intent = CommitIntent {
            id: c::random()?,
            replacements: std::array::from_fn(|index| Replacement {
                old: current[index].as_deref().map(c::digest),
                new: c::digest(new[index]),
            }),
        };
        for (index, (_, stage)) in TARGETS.into_iter().enumerate() {
            self.write_new(stage, new[index])?;
        }
        self.sync_directory()?;
        self.write_new(INTENT_STAGE, &intent.encode(master))?;
        Ok(intent)
    }

    fn publish_intent(&self) -> Result<()> {
        platform::install(&self.directory, INTENT_STAGE, INTENT, false)?;
        self.sync_directory()
    }

    // Each action is preflighted against both expected versions. Never replace one
    // file if the other file cannot be recovered.
    fn plan(&self, intent: &CommitIntent) -> Result<([bool; 2], [Vec<u8>; 2])> {
        let current = self.current()?;
        let mut install = [false; 2];
        let mut final_files = [Vec::new(), Vec::new()];
        for (index, (existing, change)) in current.into_iter().zip(intent.replacements).enumerate() {
            let existing_hash = existing.as_deref().map(c::digest);
            if existing_hash == Some(change.new) {
                final_files[index] = existing.ok_or(KeyError::RecoveryRequired)?;
            } else if existing_hash == change.old {
                let staged = self.read(TARGETS[index].1, MAX_FILE)?.ok_or(KeyError::RecoveryRequired)?;
                if c::digest(&staged) != change.new { return Err(KeyError::RecoveryRequired); }
                final_files[index] = staged;
                install[index] = true;
            } else {
                return Err(KeyError::RecoveryRequired);
            }
        }
        Ok((install, final_files))
    }

    fn install(&self, intent: &CommitIntent, index: usize) -> Result<()> {
        let (target, stage) = TARGETS[index];
        platform::install(&self.directory, stage, target, intent.replacements[index].old.is_some())?;
        self.sync_directory()
    }

    fn finish(&self, intent: &CommitIntent, install: [bool; 2]) -> Result<()> {
        for (index, should_install) in install.into_iter().enumerate() {
            if should_install {
                self.install(intent, index)?;
                #[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
                tests::fault_after_install(index)?;
            }
        }
        for (file, change) in self.current()?.iter().zip(intent.replacements) {
            if file.as_deref().map(c::digest) != Some(change.new) {
                return Err(KeyError::RecoveryRequired);
            }
        }
        self.remove_staging()?;
        self.remove_if_exists(INTENT)?;
        self.sync_directory()
    }

    pub(super) fn commit(&self, master: &[u8; 32], vault: &[u8], guard: &[u8]) -> Result<()> {
        if self.read(INTENT, INTENT_SIZE).map_err(|_| KeyError::RecoveryRequired)?.is_some() {
            return Err(KeyError::RecoveryRequired);
        }
        let intent = self.prepare(master, vault, guard)?;
        // From here on an I/O error may hide a durable commit decision.
        self.publish_intent().map_err(|_| KeyError::CommitUncertain)?;
        let (install, _) = self.plan(&intent).map_err(|_| KeyError::CommitUncertain)?;
        self.finish(&intent, install).map_err(|_| KeyError::CommitUncertain)
    }

    fn recover(&self, raw: &[u8], pass: &[u8]) -> Result<LoadedFiles> {
        let vault = self.read(TARGETS[1].0, MAX_FILE).map_err(|_| KeyError::RecoveryRequired)?;
        let candidate = match vault {
            Some(vault) => vault,
            None => self.read(TARGETS[1].1, MAX_FILE).map_err(|_| KeyError::RecoveryRequired)?
                .ok_or(KeyError::RecoveryRequired)?,
        };
        let mut opened = codec::open_vault(&candidate, pass).map_err(|error| match error {
            KeyError::InvalidCredential | KeyError::MemoryProtection => error,
            _ => KeyError::RecoveryRequired,
        })?;
        let intent = CommitIntent::decode(raw, &opened.secrets.master)?;
        let (install, [guard, vault]) = self.plan(&intent).map_err(|_| KeyError::RecoveryRequired)?;
        opened.snapshot = codec::open_trusted_prefix(&vault, &opened.prefix, &opened.secrets.master)
            .map_err(|_| KeyError::RecoveryRequired)?;
        let guard = codec::decode_guard(&guard, &opened.secrets.master, &opened.snapshot)
            .map_err(|_| KeyError::RecoveryRequired)?;
        // Re-sync the published intent before resuming after a failed directory flush.
        self.sync_directory().map_err(|_| KeyError::CommitUncertain)?;
        self.finish(&intent, install).map_err(|_| KeyError::CommitUncertain)?;
        Ok(LoadedFiles { vault: opened, guard })
    }
}

impl Drop for VaultFileLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos", windows)))]
mod tests;
