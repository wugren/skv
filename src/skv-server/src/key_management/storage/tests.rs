use super::*;
use crate::key_management::{
    ExportSelection, KdfParams, KeyStore, SshSignatureAlgorithm, VaultSession, VaultUnlockOperation,
};
use std::fs;
use std::cell::Cell;

mod managed_rsa;
mod private_keys;
mod restore;

const PASS: &[u8] = b"synthetic transaction test";

thread_local! {
    static FAIL_INSTALL_INDEX: Cell<Option<usize>> = const { Cell::new(None) };
}

pub(super) fn fault_after_install(index: usize) -> Result<()> {
    FAIL_INSTALL_INDEX.with(|fault| {
        if fault.get() == Some(index) {
            fault.set(None);
            return Err(KeyError::Io(io::ErrorKind::Other));
        }
        Ok(())
    })
}

fn secret() -> LocalSecret { LocalSecret::new(PASS.to_vec()) }

fn create(path: &Path) -> (KeyStore, KeyId) {
    let mut store = KeyStore::load_local_keys(path, LoadMode::InitializeNew, secret()).unwrap();
    let key = store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
        alias: "delete-me".into(),
        comment: None,
    }).unwrap();
    (store, key.id)
}

fn prepare_delete(store: &KeyStore) -> CommitIntent {
    let entry = &store.snapshot.entries[0];
    let guard = VaultGuard { revoked: vec![RevocationTombstone {
        id: entry.id,
        fingerprint: c::digest(&entry.public),
    }] };
    let master = &store.secrets.master;
    let next_vault = codec::encode_vault(&store.prefix, master, &VaultSnapshot::default()).unwrap();
    let next_guard = codec::encode_guard(&guard, master).unwrap();
    store.storage.as_ref().unwrap().prepare(master, &next_vault, &next_guard).unwrap()
}

fn inspect(path: &Path, id: KeyId, deleted: bool) {
    let store = KeyStore::load_local_keys(path, LoadMode::OpenExisting, secret()).unwrap();
    assert_eq!(store.list_keys().unwrap().is_empty(), deleted);
    assert_eq!(store.guard.revoked.iter().any(|t| t.id == id), deleted);
    let proof = store.sign(id, SshSignatureAlgorithm::Ed25519, b"after restart");
    if deleted { assert!(matches!(proof, Err(KeyError::NotFound))); } else { proof.unwrap(); }
}

struct PrivateDirectory {
    _base: tempfile::TempDir,
    path: std::path::PathBuf,
}

impl PrivateDirectory {
    fn path(&self) -> &Path { &self.path }
}

fn private_directory() -> PrivateDirectory {
    let base = tempfile::tempdir().unwrap();
    let path = base.path().canonicalize().unwrap().join("private");
    prepare_parent(&path.join("vault.skv")).unwrap();
    PrivateDirectory { _base: base, path }
}

#[test]
fn t058_unit_master_failure_and_release_order() {
    use crate::key_management::memory::{LockedMaster, probe::{EVENTS, Event::*, FAILURE, Failure}};

    for (failure, expected) in [
        (Some(Failure::Allocate), vec![]),
        (Some(Failure::Protect), vec![Released(true)]),
        (None, vec![Wiped(true), Unlocked(true), Released(true)]),
    ] {
        EVENTS.set(Some(Vec::new()));
        FAILURE.set(failure);
        let result = LockedMaster::new(zeroize::Zeroizing::new([0xa5; 32]));
        FAILURE.set(None);
        if failure.is_some() {
            assert!(matches!(result, Err(KeyError::MemoryProtection)));
        } else {
            let master = result.unwrap();
            assert!(master.iter().all(|byte| *byte == 0xa5));
            drop(master);
        }
        assert_eq!(EVENTS.take().unwrap(), expected);
    }
}

#[cfg(windows)]
#[test]
fn t058_dv_windows_locked_master_and_retry() {
    use crate::key_management::{
        VaultAccessError, VaultState, VaultUnlockError, memory::probe::{FAILURE, Failure},
    };
    use windows_sys::Win32::System::{
        ProcessStatus::{K32QueryWorkingSetEx, PSAPI_WORKING_SET_EX_INFORMATION},
        Threading::GetCurrentProcess,
    };

    fn assert_locked(store: &KeyStore) {
        let mut page = PSAPI_WORKING_SET_EX_INFORMATION {
            VirtualAddress: store.secrets.master.as_ptr().cast_mut().cast(),
            ..Default::default()
        };
        // SAFETY: query a live page in this process using one writable status record.
        let flags = unsafe {
            assert_ne!(K32QueryWorkingSetEx(
                GetCurrentProcess(), std::ptr::from_mut(&mut page).cast(),
                size_of::<PSAPI_WORKING_SET_EX_INFORMATION>() as u32,
            ), 0);
            page.VirtualAttributes.Flags
        };
        // PSAPI_WORKING_SET_EX_BLOCK, Valid at bit 0 and Locked at bit 22.
        assert_ne!(flags & 1, 0);
        assert_ne!(flags & (1 << 22), 0);
    }

    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let kdf = KdfParams::from_memory_kib(1024).unwrap();
    let mut key: Option<KeyInfo> = None;
    for (operation, before) in [
        (VaultUnlockOperation::Initialize, VaultState::Uninitialized),
        (VaultUnlockOperation::Unlock, VaultState::Locked),
    ] {
        let session = VaultSession::new(path.clone(), kdf);
        let original = fs::read(&path).ok();
        assert_eq!(session.state(), before);
        // Resource failures must permit immediate retry even at the credential limit.
        for _ in 0..5 {
            FAILURE.set(Some(Failure::Protect));
            let result = session.submit(operation, secret());
            FAILURE.set(None);
            assert!(matches!(result, Err(VaultUnlockError::Key(KeyError::MemoryProtection))));
            assert_eq!(session.state(), before);
            assert!(matches!(session.with_store(|_| Ok(())), Err(VaultAccessError::Locked(s)) if s == before));
            assert!(fs::read(&path).ok() == original);
        }
        assert_eq!(session.submit(operation, secret()).unwrap(), VaultState::Unlocked);
        session.with_store(|store| {
            assert_locked(store);
            if key.is_none() {
                key = Some(store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
                    alias: "synthetic".into(), comment: None,
                })?);
            }
            Ok(())
        }).unwrap();
        let info = key.as_ref().unwrap();
        let public = info.public_key.strip_prefix(b"\0\0\0\x0bssh-ed25519\0\0\0\x20").unwrap();
        let verifying = ed25519_dalek::VerifyingKey::from_bytes(public.try_into().unwrap()).unwrap();
        for message in [b"first".as_slice(), b"second", b"third"] {
            let proof = session.with_store(|store| {
                assert_locked(store);
                let signature = store.sign(info.id, SshSignatureAlgorithm::Ed25519, message)?;
                assert_locked(store);
                Ok(signature)
            }).unwrap();
            let raw = proof.0.strip_prefix(b"\0\0\0\x0bssh-ed25519\0\0\0\x40").unwrap();
            verifying.verify_strict(message, &ed25519_dalek::Signature::from_slice(raw).unwrap()).unwrap();
            assert_eq!(session.state(), VaultState::Unlocked);
        }
    }
}

#[test]
fn t01_round_trip() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let (store, id) = create(&path);
    drop(store);
    // Pin the wire bytes independently of codec constants and its decoder.
    assert!(fs::read(&path).unwrap().starts_with(b"SKV2\x03\0\0\0"));
    assert!(fs::read(dir.path().join("vault.guard")).unwrap().starts_with(b"SKVG\x01"));
    inspect(&path, id, false);
}

#[test]
fn t02_unsafe_directory() {
    let dir = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(AtomicVaultStorage::open(&dir.path().join("vault.skv")).is_err());
    assert!(!dir.path().join("vault.lock").exists());
    let private = private_directory();
    let link = dir.path().join("redirect");
    #[cfg(unix)]
    std::os::unix::fs::symlink(private.path(), &link).unwrap();
    #[cfg(windows)]
    {
        // Junctions do not require the symlink privilege.
        assert!(std::process::Command::new("cmd.exe").args(["/d","/c","mklink","/J"])
            .arg(&link).arg(private.path()).status().unwrap().success());
    }
    assert!(AtomicVaultStorage::open(&link.join("vault.skv")).is_err());
    assert!(!private.path().join("vault.lock").exists());
}

#[test]
fn t02_unsupported_volume() {
    #[cfg(windows)]
    {
        // A UNC prefix is rejected before opening the share.
        let remote = Path::new(r"\\localhost\unsupported-share\vault.skv");
        assert!(matches!(AtomicVaultStorage::open(remote), Err(KeyError::UnsupportedStorage)));
    }
    let mut root = std::env::var_os("SKV_TEST_UNSUPPORTED_VOLUME").map(std::path::PathBuf::from);
    #[cfg(target_os = "linux")]
    if root.is_none() && Path::new("/dev/shm").is_dir() {
        root = Some("/dev/shm".into());
    }
    let Some(root) = root.take() else {
        eprintln!("No unsupported local volume supplied; on-disk preservation unverified here");
        return;
    };
    let dir = tempfile::tempdir_in(root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    }
    let path = dir.path().join("vault.skv");
    fs::write(&path, b"synthetic sentinel").unwrap();
    assert!(matches!(AtomicVaultStorage::open(&path), Err(KeyError::UnsupportedStorage)));
    assert_eq!(fs::read(&path).unwrap(), b"synthetic sentinel");
    assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn t03_exclusive_lock() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let storage = AtomicVaultStorage::open(&path).unwrap();
    assert!(matches!(AtomicVaultStorage::open(&path), Err(KeyError::VaultBusy)));
    drop(storage);
    AtomicVaultStorage::open(&path).unwrap();
}

#[test]
fn t05_invalid_input_preserves_files() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    drop(create(&path));
    let mut bytes = fs::read(&path).unwrap();
    let wrong = LocalSecret::new(b"wrong synthetic passphrase".to_vec());
    assert!(matches!(KeyStore::open_local(&path, wrong), Err(KeyError::InvalidCredential)));
    assert_eq!(fs::read(&path).unwrap(), bytes);
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(KeyStore::open_local(&path, secret()).is_err());
    assert_eq!(fs::read(&path).unwrap(), bytes);
}
#[test]
fn t009_replay_protocol() {
    for cut in ["prepared", "published", "guard", "installed", "staging-removed", "finished"] {
        let dir = private_directory();
        let path = dir.path().join("vault.skv");
        let (store, id) = create(&path);
        let intent = prepare_delete(&store);
        let storage = store.storage.as_ref().unwrap();
        if cut != "prepared" { storage.publish_intent().unwrap(); }
        if matches!(cut, "guard" | "installed" | "staging-removed" | "finished") {
            storage.install(&intent, 0).unwrap();
        }
        if matches!(cut, "installed" | "staging-removed" | "finished") {
            storage.install(&intent, 1).unwrap();
        }
        if matches!(cut, "staging-removed" | "finished") { storage.remove_staging().unwrap(); }
        if cut == "finished" {
            storage.remove_if_exists(INTENT).unwrap();
            storage.sync_directory().unwrap();
        }
        drop(store);
        inspect(&path, id, cut != "prepared");
        assert!(!dir.path().join(INTENT).exists(), "{cut}");
        inspect(&path, id, cut != "prepared");
    }
}

#[test]
fn t009_invalid_or_missing_evidence_does_not_install_anything() {
    for problem in ["bad-intent", "lost-image"] {
        let dir = private_directory();
        let path = dir.path().join("vault.skv");
        let (store, id) = create(&path);
        let before = store.storage.as_ref().unwrap().current().unwrap();
        prepare_delete(&store);
        store.storage.as_ref().unwrap().publish_intent().unwrap();
        if problem == "lost-image" {
            store.storage.as_ref().unwrap().remove_if_exists(TARGETS[1].1).unwrap();
        } else {
            let mut intent = fs::read(dir.path().join(INTENT)).unwrap();
            *intent.last_mut().unwrap() ^= 1;
            fs::write(dir.path().join(INTENT), intent).unwrap();
        }
        drop(store);
        assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret()), Err(KeyError::RecoveryRequired)));
        let storage = AtomicVaultStorage::open(&path).unwrap();
        assert_eq!(storage.current().unwrap(), before);
        storage.remove_if_exists(INTENT).unwrap();
        drop(storage);
        inspect(&path, id, false);
    }
}

#[test]
fn t006_existing_recovery_state_blocks_loaded_instance() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let (mut store, id) = create(&path);
    prepare_delete(&store);
    store.storage.as_ref().unwrap().publish_intent().unwrap();
    assert!(matches!(store.delete_key(id), Err(KeyError::RecoveryRequired)));
    assert!(matches!(store.list_keys(), Err(KeyError::RecoveryRequired)));
    assert!(matches!(store.sign(id, SshSignatureAlgorithm::Ed25519, b"before recovery"), Err(KeyError::RecoveryRequired)));
    drop(store);
    inspect(&path, id, true);
}

#[test]
fn t006_post_commit_failure_poisoned_and_recovers() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let (mut store, id) = create(&path);
    FAIL_INSTALL_INDEX.set(Some(0));
    assert!(matches!(store.delete_key(id), Err(KeyError::CommitUncertain)));
    assert!(dir.path().join(INTENT).exists());
    assert!(matches!(store.list_keys(), Err(KeyError::RecoveryRequired)));
    drop(store);
    inspect(&path, id, true);
}

#[test]
fn t009_interrupted_replay_resumes() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let (store, id) = create(&path);
    let intent = prepare_delete(&store);
    store.storage.as_ref().unwrap().publish_intent().unwrap();
    drop(store);
    FAIL_INSTALL_INDEX.set(Some(0));
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret()), Err(KeyError::CommitUncertain)));
    assert_eq!(c::digest(&fs::read(dir.path().join(TARGETS[0].0)).unwrap()), intent.replacements[0].new);
    assert_eq!(Some(c::digest(&fs::read(&path).unwrap())), intent.replacements[1].old);
    assert!(dir.path().join(INTENT).exists());
    inspect(&path, id, true);
}

// Called by the disposable VM driver. At the cut marker the guest never
// performs another filesystem operation, and the host destroys the VM.
#[test]
#[ignore = "called inside an isolated VM by the power-cut driver"]
fn t010_guest_fixture() {
    let action = std::env::var("SKV_POWER_ACTION").unwrap();
    let path = Path::new("/disk/vault.skv");
    if let Some(phase) = action.strip_prefix("probe-") {
        let deleted = phase != "before";
        let store = KeyStore::load_local_keys(path, LoadMode::OpenExisting, secret()).unwrap();
        assert_eq!(store.list_keys().unwrap().is_empty(), deleted);
        assert_eq!(store.guard.revoked.len(), usize::from(deleted));
        if deleted {
            let id = store.guard.revoked[0].id;
            assert!(matches!(store.sign(id, SshSignatureAlgorithm::Ed25519, b"cold boot"), Err(KeyError::NotFound)));
        }
        drop(store);
        let again = KeyStore::load_local_keys(path, LoadMode::OpenExisting, secret()).unwrap();
        assert_eq!(again.guard.revoked.len(), usize::from(deleted));
        assert!(!Path::new("/disk/vault.txn").exists());
        println!("SKV_PROBE_PASS {phase}");
    } else {
        let (mut store, id) = create(path);
        if action == "after" {
            store.delete_key(id).unwrap();
        } else {
            let intent = prepare_delete(&store);
            if action == "mid" {
                store.storage.as_ref().unwrap().publish_intent().unwrap();
                store.storage.as_ref().unwrap().install(&intent, 0).unwrap();
            } else {
                assert_eq!(action, "before");
            }
        }
        std::hint::black_box(&store);
        println!("SKV_CUT_READY {action}");
        loop { std::thread::park(); }
    }
}


fn kdf_header(bytes: &[u8], magic: &[u8; 4], version: u8) -> (u32, u32, u32, [u8; 16]) {
    use minicbor::Decoder;
    assert!(bytes.starts_with(magic));
    assert_eq!(bytes[4], version);
    assert_eq!(&bytes[5..8], &[0, 0, 0]);
    assert_eq!(u32::from_be_bytes(bytes[8..12].try_into().unwrap()), 1);
    let len = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let params = &bytes[16..16 + len];
    let mut d = Decoder::new(params);
    assert_eq!(d.map().unwrap(), Some(4));
    assert_eq!(d.str().unwrap(), "salt");
    let salt: [u8; 16] = d.bytes().unwrap().try_into().unwrap();
    assert_eq!(d.str().unwrap(), "m_cost");
    let memory = d.u32().unwrap();
    assert_eq!(d.str().unwrap(), "p_cost");
    let lanes = d.u32().unwrap();
    assert_eq!(d.str().unwrap(), "t_cost");
    let time = d.u32().unwrap();
    assert_eq!(d.position(), params.len());
    (memory, time, lanes, salt)
}

fn encode_kdf_params(salt: &[u8; 16], memory: u32, time: u32, lanes: u32) -> Vec<u8> {
    use minicbor::Encoder;
    let mut e = Encoder::new(Vec::new());
    e.map(4).unwrap()
        .str("salt").unwrap().bytes(salt).unwrap()
        .str("m_cost").unwrap().u32(memory).unwrap()
        .str("p_cost").unwrap().u32(lanes).unwrap()
        .str("t_cost").unwrap().u32(time).unwrap();
    e.into_writer()
}

fn replace_kdf_params(valid: &[u8], params: &[u8]) -> Vec<u8> {
    let old_len = u32::from_be_bytes(valid[12..16].try_into().unwrap()) as usize;
    let mut out = valid[..12].to_vec();
    out.extend_from_slice(&(params.len() as u32).to_be_bytes());
    out.extend_from_slice(params);
    out.extend_from_slice(&valid[16 + old_len..]);
    out
}

#[test]
fn t002_new_vault_and_backup_header_uses_kdf_params_and_round_trip() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let custom = KdfParams::from_memory_kib(1536).unwrap();
    let session = VaultSession::new(path.clone(), custom);
    session.submit(VaultUnlockOperation::Initialize, secret()).unwrap();
    assert!(!path.exists(), "deferred initialize must not create vault file");
    session.with_store(|store| {
        store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
            alias: "configured-kdf".into(),
            comment: None,
        })
    }).unwrap();
    let vault_bytes = fs::read(&path).unwrap();
    let (memory, time, lanes, salt) = kdf_header(&vault_bytes, b"SKV2", 3);
    assert_eq!((memory, time, lanes), (1536, 4, 4));
    assert_eq!(salt.len(), 16);

    let bundle = session.export_keys(ExportSelection::All, secret()).unwrap();
    let (bundle_memory, bundle_time, bundle_lanes, bundle_salt) = kdf_header(&bundle, b"SKVX", 2);
    assert_eq!((bundle_memory, bundle_time, bundle_lanes), (1536, 4, 4));
    assert_eq!(bundle_salt.len(), 16);
    drop(session);

    let store = KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret()).unwrap();
    assert_eq!(store.list_keys().unwrap().len(), 1);
    assert!(matches!(
        codec::decode_bundle(&bundle, b"wrong passphrase"),
        Err(KeyError::InvalidCredential)
    ));
    let decoded = codec::decode_bundle(&bundle, PASS).unwrap();
    assert_eq!(decoded.snapshot.entries.len(), 1);
    assert_eq!(decoded.snapshot.entries[0].alias, "configured-kdf");
    drop(store);
    assert_eq!(fs::read(&path).unwrap(), vault_bytes);
    assert!(matches!(
        KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret_with(b"wrong passphrase")),
        Err(KeyError::InvalidCredential)
    ));
    assert_eq!(fs::read(&path).unwrap(), vault_bytes);

    let default_dir = private_directory();
    let default_path = default_dir.path().join("vault.skv");
    let _default_store = KeyStore::load_local_keys(&default_path, LoadMode::InitializeNew, secret()).unwrap();
    let default_bytes = fs::read(&default_path).unwrap();
    let (memory, time, lanes, _) = kdf_header(&default_bytes, b"SKV2", 3);
    assert_eq!((memory, time, lanes), (63_488, 4, 4));
}

fn secret_with(bytes: &[u8]) -> LocalSecret {
    LocalSecret::new(bytes.to_vec())
}

#[test]
fn t003_legacy_vault_opens_without_rewrite() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let legacy = KdfParams { memory_kib: 1024 * 1024, time: 4, lanes: 4 };
    let mut store = KeyStore::initialize_deferred(&path, secret(), legacy).unwrap();
    let created = store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
        alias: "legacy-kdf".into(),
        comment: None,
    }).unwrap();
    drop(store);
    let legacy_bytes = fs::read(&path).unwrap();
    let (memory, time, lanes, _) = kdf_header(&legacy_bytes, b"SKV2", 3);
    assert_eq!((memory, time, lanes), (1_048_576, 4, 4));

    let reopened = KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret()).unwrap();
    let legacy_bundle = reopened.export_keys_with_kdf(ExportSelection::All, secret(), legacy).unwrap();
    let (bundle_memory, bundle_time, bundle_lanes, _) = kdf_header(&legacy_bundle, b"SKVX", 2);
    assert_eq!((bundle_memory, bundle_time, bundle_lanes), (1_048_576, 4, 4));
    assert_eq!(codec::decode_bundle(&legacy_bundle, PASS).unwrap().snapshot.entries.len(), 1);
    let keys = reopened.list_keys().unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].id, created.id);
    assert_eq!(keys[0].alias, "legacy-kdf");
    drop(reopened);
    assert_eq!(fs::read(&path).unwrap(), legacy_bytes, "opening a legacy vault must not rewrite it");
}

#[test]
fn t003_malformed_or_out_of_range_params_rejected_before_allocation() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let mut template_store = KeyStore::load_local_keys(&path, LoadMode::InitializeNew, secret()).unwrap();
    template_store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
        alias: "template".into(),
        comment: None,
    }).unwrap();
    let template_bundle = template_store.export_keys(ExportSelection::All, secret()).unwrap();
    drop(template_store);
    let template = fs::read(&path).unwrap();
    let (memory, time, lanes, salt) = kdf_header(&template, b"SKV2", 3);
    assert_eq!((memory, time, lanes), (63_488, 4, 4));

    let wrong_order = {
        use minicbor::Encoder;
        let mut e = Encoder::new(Vec::new());
        e.map(4).unwrap()
            .str("salt").unwrap().bytes(&salt).unwrap()
            .str("p_cost").unwrap().u32(4).unwrap()
            .str("m_cost").unwrap().u32(1024).unwrap()
            .str("t_cost").unwrap().u32(4).unwrap();
        e.into_writer()
    };
    let unknown_key = {
        use minicbor::Encoder;
        let mut e = Encoder::new(Vec::new());
        e.map(4).unwrap()
            .str("salt").unwrap().bytes(&salt).unwrap()
            .str("x_cost").unwrap().u32(1024).unwrap()
            .str("p_cost").unwrap().u32(4).unwrap()
            .str("t_cost").unwrap().u32(4).unwrap();
        e.into_writer()
    };
    let mut trailing = encode_kdf_params(&salt, 1024, 4, 4);
    trailing.push(0);
    let variants = [
        ("above maximum", encode_kdf_params(&salt, u32::MAX, 4, 4)),
        ("below minimum", encode_kdf_params(&salt, 0, 4, 4)),
        ("wrong time cost", encode_kdf_params(&salt, 1024, 5, 4)),
        ("wrong lanes", encode_kdf_params(&salt, 1024, 4, 2)),
        ("wrong key order", wrong_order),
        ("unknown key", unknown_key),
        ("trailing bytes", trailing),
    ];
    for (name, params) in variants {
        let fake = replace_kdf_params(&template, &params);
        fs::write(&path, &fake).unwrap();
        assert!(
            matches!(
                KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret()),
                Err(KeyError::InvalidFormat)
            ),
            "{name} must be rejected as InvalidFormat before derivation"
        );
        assert_eq!(fs::read(&path).unwrap(), fake, "{name} must leave file unchanged");
        let fake_bundle = replace_kdf_params(&template_bundle, &params);
        assert!(
            matches!(codec::decode_bundle(&fake_bundle, PASS), Err(KeyError::InvalidFormat)),
            "bundle {name} must be rejected as InvalidFormat before derivation"
        );
    }
}
