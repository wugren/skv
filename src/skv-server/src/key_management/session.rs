use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use subtle::ConstantTimeEq;

use super::{ExportSelection, KdfParams, KeyError, KeyStore, LocalSecret, codec};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VaultState {
    Uninitialized,
    Locked,
    Unlocked,
}

impl VaultState {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Uninitialized => "uninitialized",
            Self::Locked => "locked",
            Self::Unlocked => "unlocked",
        }
    }
}

const MAX_FAILED_ATTEMPTS: u32 = 5;
const FAILURE_WINDOW: Duration = Duration::from_secs(60);

#[derive(Debug)]
pub(crate) enum VaultAccessError {
    Locked(VaultState),
    Key(KeyError),
}

#[derive(Debug)]
pub(crate) enum VaultUnlockError {
    Key(KeyError),
    TooManyAttempts,
    Conflict(VaultState),
}

impl From<VaultAccessError> for VaultUnlockError {
    fn from(error: VaultAccessError) -> Self {
        match error {
            VaultAccessError::Locked(state) => Self::Conflict(state),
            VaultAccessError::Key(error) => Self::Key(error),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum VaultUnlockOperation {
    Unlock,
    Initialize,
}

impl VaultUnlockOperation {
    fn expected_state(self) -> VaultState {
        match self {
            Self::Unlock => VaultState::Locked,
            Self::Initialize => VaultState::Uninitialized,
        }
    }
}

struct UnlockGate {
    failures: u32,
    window_start: Option<Instant>,
}

pub(crate) struct VaultSession {
    path: PathBuf,
    kdf: KdfParams,
    store: Mutex<Option<Arc<Mutex<KeyStore>>>>,
    unlock: Mutex<UnlockGate>,
    confirmation_failures: Mutex<Vec<Instant>>,
}

impl VaultSession {
    pub(crate) fn new(path: PathBuf, kdf: KdfParams) -> Self {
        Self {
            path,
            kdf,
            store: Mutex::new(None),
            confirmation_failures: Mutex::default(),
            unlock: Mutex::new(UnlockGate {
                failures: 0,
                window_start: None,
            }),
        }
    }

    /// The caller holds the user's exclusive operation permit.
    pub(crate) fn lock(&self) {
        let _unlock = self.unlock.lock().unwrap_or_else(|e| e.into_inner());
        let store = self.store.lock().unwrap_or_else(|e| e.into_inner()).take();
        drop(store);
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn state(&self) -> VaultState {
        let store = self.store.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if store.is_some() {
            VaultState::Unlocked
        } else if has_vault_state(&self.path) {
            VaultState::Locked
        } else {
            VaultState::Uninitialized
        }
    }

    #[cfg(test)]
    pub(crate) fn from_shared(path: PathBuf, store: Arc<Mutex<KeyStore>>) -> Self {
        Self {
            path,
            kdf: KdfParams::default(),
            store: Mutex::new(Some(store)),
            confirmation_failures: Mutex::default(),
            unlock: Mutex::new(UnlockGate {
                failures: 0,
                window_start: None,
            }),
        }
    }

    pub(crate) fn submit(
        &self,
        operation: VaultUnlockOperation,
        passphrase: LocalSecret,
    ) -> Result<VaultState, VaultUnlockError> {
        let mut gate = self
            .unlock
            .lock()
            .map_err(|_| VaultUnlockError::Key(KeyError::VaultBusy))?;
        let unlocked = self
            .store
            .lock()
            .map_err(|_| VaultUnlockError::Key(KeyError::VaultBusy))?
            .is_some();
        let actual = if unlocked {
            VaultState::Unlocked
        } else if has_vault_state(&self.path) {
            VaultState::Locked
        } else {
            VaultState::Uninitialized
        };
        if actual != operation.expected_state() {
            return Err(VaultUnlockError::Conflict(actual));
        }
        let now = Instant::now();
        if let Some(start) = gate.window_start {
            if now.duration_since(start) >= FAILURE_WINDOW {
                gate.failures = 0;
                gate.window_start = None;
            } else if gate.failures >= MAX_FAILED_ATTEMPTS {
                return Err(VaultUnlockError::TooManyAttempts);
            }
        }
        let opened = match operation {
            VaultUnlockOperation::Unlock => KeyStore::open_local(&self.path, passphrase),
            VaultUnlockOperation::Initialize => KeyStore::initialize_deferred(&self.path, passphrase, self.kdf),
        };
        let store = match opened {
            Ok(store) => store,
            // A host resource error must not spend (or reset) the credential budget.
            Err(error @ KeyError::MemoryProtection) => return Err(VaultUnlockError::Key(error)),
            Err(error) => {
                if gate.window_start.is_none() {
                    gate.window_start = Some(now);
                }
                gate.failures = gate.failures.saturating_add(1);
                return Err(VaultUnlockError::Key(error));
            }
        };
        let mut guard = self
            .store
            .lock()
            .map_err(|_| VaultUnlockError::Key(KeyError::VaultBusy))?;
        if guard.is_none() {
            *guard = Some(Arc::new(Mutex::new(store)));
        }
        gate.failures = 0;
        gate.window_start = None;
        Ok(VaultState::Unlocked)
    }

    pub(crate) fn confirm(&self, passphrase: LocalSecret) -> Result<(), VaultUnlockError> {
        // Serialize confirmation attempts across import and view, without
        // holding the signing store's lock during Argon2.
        let mut failures = self.confirmation_failures.lock()
            .map_err(|_| VaultUnlockError::Key(KeyError::VaultBusy))?;
        let prefix = self.with_store(|store| {
            store.check_available()?;
            Ok(store.prefix.clone())
        })?;
        let now = Instant::now();
        failures.retain(|at| now.duration_since(*at) < FAILURE_WINDOW);
        if failures.len() >= MAX_FAILED_ATTEMPTS as usize {
            return Err(VaultUnlockError::TooManyAttempts);
        }
        let master = match codec::confirm_prefix(&prefix, &passphrase.0) {
            Ok(master) => master,
            Err(error) => {
                if matches!(error, KeyError::InvalidCredential) {
                    failures.push(Instant::now());
                }
                return Err(VaultUnlockError::Key(error));
            }
        };
        self.with_store(|store| {
            store.check_available()?;
            if !bool::from(master.as_slice().ct_eq(store.secrets.master.as_slice())) {
                return Err(KeyError::RecoveryRequired);
            }
            Ok(())
        })?;
        failures.clear();
        Ok(())
    }

    pub(crate) fn export_keys(
        &self,
        selection: ExportSelection,
        passphrase: LocalSecret,
    ) -> Result<Vec<u8>, VaultAccessError> {
        let kdf = self.kdf;
        self.with_store(|store| store.export_keys_with_kdf(selection, passphrase, kdf))
    }

    pub(crate) fn with_store<T>(
        &self,
        apply: impl FnOnce(&mut KeyStore) -> Result<T, KeyError>,
    ) -> Result<T, VaultAccessError> {
        let shared = self
            .store
            .lock()
            .map_err(|_| VaultAccessError::Key(KeyError::VaultBusy))?
            .clone();
        let Some(shared) = shared else {
            let state = if has_vault_state(&self.path) {
                VaultState::Locked
            } else {
                VaultState::Uninitialized
            };
            return Err(VaultAccessError::Locked(state));
        };
        let mut store = shared
            .lock()
            .map_err(|_| VaultAccessError::Key(KeyError::VaultBusy))?;
        apply(&mut store).map_err(VaultAccessError::Key)
    }
}

fn has_vault_state(path: &Path) -> bool {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let filename = path.file_name().and_then(|name| name.to_str()).unwrap_or("vault.skv");
    for name in [filename, "vault.guard", "vault.txn"] {
        match directory.join(name).symlink_metadata() {
            Ok(_) => return true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return true,
        }
    }
    false
}
