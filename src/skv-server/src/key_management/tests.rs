use super::*;
use ed25519_dalek::Verifier;
use std::{fs, os::unix::fs::PermissionsExt, process::Command, time::{SystemTime, UNIX_EPOCH}};

const STORE_PASS: &[u8] = b"synthetic vault test";
const PACK_PASS: &[u8] = b"synthetic package test";

fn directory() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn vault(dir: &tempfile::TempDir) -> std::path::PathBuf {
    dir.path().join("vault.skv")
}

fn pass(bytes: &[u8]) -> LocalSecret { LocalSecret::new(bytes.to_vec()) }

fn init(path: &Path) -> KeyStore {
    KeyStore::load_local_keys(path, LoadMode::InitializeNew, pass(STORE_PASS)).unwrap()
}

fn reopen(path: &Path) -> KeyStore {
    KeyStore::load_local_keys(path, LoadMode::OpenExisting, pass(STORE_PASS)).unwrap()
}

fn new(store: &mut KeyStore, algo: KeyAlgorithm, alias: &str) -> KeyInfo {
    store.create_key(algo, NewKeyMetadata { alias: alias.to_owned(), comment: None }).unwrap()
}

fn persist_child(path: &Path, operation: &str) {
    let status = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "key_management::tests::durable_child", "--ignored", "--nocapture"])
        .env("SKV_TEST_VAULT", path)
        .env("SKV_TEST_MUTATION", operation)
        .status().unwrap();
    assert_eq!(status.code(), Some(42));
}

#[test]
#[ignore = "subprocess helper that deliberately exits without destructors"]
fn durable_child() {
    let path = std::env::var_os("SKV_TEST_VAULT").unwrap();
    let operation = std::env::var("SKV_TEST_MUTATION").unwrap();
    let path = Path::new(&path);
    if operation == "new-ed" {
        let mut store = init(path);
        new(&mut store, KeyAlgorithm::Ed25519, "ed");
        std::hint::black_box(&store);
        std::process::exit(42);
    }
    let mut store = reopen(path);
    if operation == "new-p256" {
        new(&mut store, KeyAlgorithm::EcdsaP256, "p256");
    } else if let Some(setting) = operation.strip_prefix("import-") {
        let pack = match setting {
            "normal" => PACK_PASS,
            "empty" => b"",
            "weak" => b"x",
            _ => panic!("unknown fixture setting"),
        };
        let infos = store.import_keys(&path.with_file_name("backup.skvx"), pass(pack)).unwrap();
        assert_eq!(infos.len(), 1);
    } else {
        let id = store.list_keys().unwrap()[0].id;
        let patch = if operation == "modify" {
            KeyConfigPatch { alias: Some("renamed".into()), comment: CommentPatch::Set("kept".into()) }
        } else {
            KeyConfigPatch { alias: None, comment: CommentPatch::Clear }
        };
        store.update_key_config(id, patch).unwrap();
    }
    std::hint::black_box(&store);
    std::process::exit(42);
}

#[test]
fn t001_create_update_reload() {
    let dir = directory();
    let path = vault(&dir);
    persist_child(&path, "new-ed");
    let first = reopen(&path).list_keys().unwrap();
    assert_eq!(first.len(), 1);
    persist_child(&path, "new-p256");
    let store = reopen(&path);
    let before = store.list_keys().unwrap();
    assert_eq!(before.len(), 2);
    assert_eq!(before[0], first[0]);
    assert_eq!([KeyAlgorithm::Ed25519, KeyAlgorithm::EcdsaP256], [before[0].algorithm, before[1].algorithm]);
    drop(store);
    persist_child(&path, "modify");
    let store = reopen(&path);
    let after = store.list_keys().unwrap();
    let updated = &after[0];
    assert_eq!((&updated.id, &updated.public_key, &updated.fingerprint),
               (&before[0].id, &before[0].public_key, &before[0].fingerprint));
    assert_eq!(updated.alias, "renamed");
    assert_eq!(updated.comment.as_deref(), Some("kept"));
    drop(store);
    persist_child(&path, "clear");
    assert_eq!(reopen(&path).list_keys().unwrap()[0].comment, None);
}

#[test]
fn t002_atomic_import_rejection() {
    let dir = directory();
    let path = vault(&dir);
    let mut store = init(&path);
    let original = new(&mut store, KeyAlgorithm::Ed25519, "retained");
    let own = store.snapshot.entries[0].clone();
    let src = directory();
    let mut other = init(&vault(&src));
    new(&mut other, KeyAlgorithm::Ed25519, "valid-first");
    new(&mut other, KeyAlgorithm::EcdsaP256, "second");
    let mut valid = other.export_keys(ExportSelection::All, pass(PACK_PASS)).unwrap();
    let package = dir.path().join("invalid.skvx");
    fs::write(&package, &valid).unwrap();
    assert!(matches!(store.import_keys(&package, pass(b"wrong")), Err(KeyError::InvalidCredential)));
    *valid.last_mut().unwrap() ^= 1;
    fs::write(&package, &valid).unwrap();
    assert!(matches!(store.import_keys(&package, pass(PACK_PASS)), Err(KeyError::InvalidFormat)));
    let foreign = &other.snapshot.entries[0];
    let foreign = codec::rewrap(foreign, &other.secrets.master, &store.secrets.master).unwrap();
    for conflict in ["id", "alias"] {
        let mut second = codec::rewrap(
            &other.snapshot.entries[1], &other.secrets.master, &store.secrets.master,
        ).unwrap();
        match conflict {
            "id" => {
                let secret = codec::open_private(&second, &store.secrets.master).unwrap();
                second.id = own.id;
                codec::seal(&mut second, &store.secrets.master, &secret).unwrap();
            }
            "alias" => second.alias.clone_from(&own.alias),
            _ => unreachable!(),
        }
        let package_bytes = codec::encode_bundle(&[&foreign, &second], &store.secrets.master, PACK_PASS, KdfParams::default()).unwrap();
        fs::write(&package, package_bytes).unwrap();
        assert!(matches!(store.import_keys(&package, pass(PACK_PASS)), Err(KeyError::Conflict)));
    }
    drop(store);
    assert_eq!(reopen(&path).list_keys().unwrap(), vec![original]);
}

#[test]
fn t003_loading_and_exclusive_instance() {
    let dir = directory();
    let path = vault(&dir);
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(STORE_PASS)), Err(KeyError::NotFound)));
    let store = init(&path);
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(STORE_PASS)), Err(KeyError::VaultBusy)));
    assert!(store.list_keys().unwrap().is_empty());
    drop(store);
    assert!(reopen(&path).list_keys().unwrap().is_empty());
}

#[test]
fn t004_delete_and_never_revive() {
    let dir = directory();
    let path = vault(&dir);
    let mut store = init(&path);
    let info = new(&mut store, KeyAlgorithm::Ed25519, "gone");
    let sealed = store.snapshot.entries[0].sealed.clone();
    let wrapped = store.snapshot.entries[0].wrapped.clone();
    let shared = std::sync::RwLock::new(store);
    let package = std::thread::scope(|scope| {
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (applied_tx, applied_rx) = std::sync::mpsc::channel();
        let read_access = shared.read().unwrap();
        let shared = &shared;
        let id = info.id;
        scope.spawn(move || {
            ready_tx.send(()).unwrap();
            shared.write().unwrap().delete_key(id).unwrap();
            applied_tx.send(()).unwrap();
        });
        ready_rx.recv().unwrap();
        read_access.sign(id, SshSignatureAlgorithm::Ed25519, b"before").unwrap();
        let package = read_access.export_keys(ExportSelection::Ids(vec![id]), pass(PACK_PASS)).unwrap();
        assert!(matches!(applied_rx.try_recv(), Err(std::sync::mpsc::TryRecvError::Empty)));
        drop(read_access);
        applied_rx.recv().unwrap();
        package
    });
    let store = shared.into_inner().unwrap();
    assert!(matches!(store.sign(info.id, SshSignatureAlgorithm::Ed25519, b"after"), Err(KeyError::NotFound)));
    drop(store);
    let disk = fs::read(&path).unwrap();
    assert!(!disk.windows(sealed.len()).any(|part| part == sealed));
    assert!(!disk.windows(wrapped.len()).any(|part| part == wrapped));
    let mut store = reopen(&path);
    assert!(matches!(store.export_keys(ExportSelection::Ids(vec![info.id]), pass(PACK_PASS)), Err(KeyError::NotFound)));
    let input = dir.path().join("old.skvx");
    fs::write(&input, package).unwrap();
    assert!(matches!(store.import_keys(&input, pass(PACK_PASS)), Err(KeyError::Conflict)));
    assert!(store.list_keys().unwrap().is_empty());
}

#[test]
fn t004_live_keys_always_have_reserved_revocation_capacity() {
    let dir = directory();
    let path = vault(&dir);
    let mut store = init(&path);
    let mut guard = VaultGuard::default();
    for i in 1..types::MAX_TOMBSTONES {
        let number = (i as u64).to_be_bytes();
        let mut id = [0; 16];
        id[8..].copy_from_slice(&number);
        guard.revoked.push(RevocationTombstone { id: KeyId(id), fingerprint: crypto::digest(&number) });
    }
    store.commit(VaultSnapshot::default(), guard).unwrap();
    let last = new(&mut store, KeyAlgorithm::Ed25519, "last");
    assert!(matches!(store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
        alias: "too-many".into(), comment: None,
    }), Err(KeyError::TooLarge)));
    let archive = dir.path().join("import.skvx");
    let other = directory();
    let mut src = init(&vault(&other));
    new(&mut src, KeyAlgorithm::EcdsaP256, "foreign");
    fs::write(&archive, src.export_keys(ExportSelection::All, pass(PACK_PASS)).unwrap()).unwrap();
    assert!(matches!(store.import_keys(&archive, pass(PACK_PASS)), Err(KeyError::TooLarge)));
    store.delete_key(last.id).unwrap();
    drop(store);
    let store = reopen(&path);
    assert!(store.list_keys().unwrap().is_empty());
    assert_eq!(store.guard.revoked.len(), types::MAX_TOMBSTONES);
}

#[test]
fn t005_binary_round_trip_and_passphrase_policy() {
    let source = directory();
    let mut store = init(&vault(&source));
    let kept = new(&mut store, KeyAlgorithm::Ed25519, "kept");
    new(&mut store, KeyAlgorithm::EcdsaP256, "omitted");
    for (setting, supplied) in [("normal", PACK_PASS), ("empty", b"".as_slice()), ("weak", b"x".as_slice())] {
        let bytes = store.export_keys(ExportSelection::Ids(vec![kept.id]), pass(supplied)).unwrap();
        assert!(bytes.starts_with(b"SKVX\x02"));
        assert!(!bytes.windows(kept.public_key.len()).any(|window| window == kept.public_key));
        assert!(matches!(codec::decode_bundle(&bytes, b"unrelated"), Err(KeyError::InvalidCredential)));
        let decoded = codec::decode_bundle(&bytes, supplied).unwrap();
        assert_eq!(decoded.snapshot.entries.len(), 1);
        assert_eq!(summary(&decoded.snapshot.entries[0]), kept);
        let target = directory();
        let path = vault(&target);
        drop(init(&path));
        fs::write(target.path().join("backup.skvx"), bytes).unwrap();
        persist_child(&path, &format!("import-{setting}"));
        assert_eq!(reopen(&path).list_keys().unwrap(), vec![summary(&decoded.snapshot.entries[0])]);
    }
}

#[test]
fn t006_load_and_precommit_failure() {
    let dir = directory();
    let path = vault(&dir);
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(STORE_PASS)), Err(KeyError::NotFound)));
    assert!(!path.exists());
    let mut store = init(&path);
    let existing = new(&mut store, KeyAlgorithm::Ed25519, "consistent");
    let files = (fs::read(&path).unwrap(), fs::read(dir.path().join("vault.guard")).unwrap());
    let prefix_len = store.prefix.len();
    let record_len = u32::from_be_bytes(files.0[prefix_len + 4..prefix_len + 8].try_into().unwrap()) as usize;
    assert_eq!(files.0.len(), prefix_len + 8 + record_len + 32);
    assert_eq!(files.0[prefix_len + 8], 0xa7, "record starts with definite CBOR map");
    let poison_staging = dir.path().join(".vault.skv.stage");
    fs::create_dir(&poison_staging).unwrap();
    assert!(matches!(store.update_key_config(existing.id, KeyConfigPatch { alias: Some("not applied".into()), ..Default::default() }), Err(KeyError::Io(_))));
    assert_eq!(store.list_keys().unwrap(), vec![existing]);
    assert_eq!(fs::read(&path).unwrap(), files.0);
    assert_eq!(fs::read(dir.path().join("vault.guard")).unwrap(), files.1);
    drop(store);
    fs::remove_dir(poison_staging).unwrap();
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::InitializeNew, pass(STORE_PASS)), Err(KeyError::AlreadyExists)));
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(b"incorrect")), Err(KeyError::InvalidCredential)));
    let mut invalid_frame = files.0.clone();
    invalid_frame[prefix_len + 4..prefix_len + 8].fill(0);
    fs::write(&path, &invalid_frame).unwrap();
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(b"incorrect")), Err(KeyError::InvalidFormat)));
    assert_eq!(fs::read(&path).unwrap(), invalid_frame);
    let mut bad = files.0.clone();
    *bad.last_mut().unwrap() ^= 1;
    fs::write(&path, &bad).unwrap();
    assert!(matches!(KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(STORE_PASS)), Err(KeyError::InvalidFormat)));
    assert_eq!(fs::read(&path).unwrap(), bad);
}

fn string(input: &mut &[u8]) -> Vec<u8> {
    let size = u32::from_be_bytes(input[..4].try_into().unwrap()) as usize;
    let out = input[4..4 + size].to_vec();
    *input = &input[4 + size..];
    out
}

fn scalar(input: &mut &[u8]) -> [u8; 32] {
    let bytes = string(input);
    let mut value = [0; 32];
    assert!(bytes.len() <= 33 && bytes.first().is_some_and(|byte| byte & 0x80 == 0));
    let bytes = if bytes[0] == 0 { &bytes[1..] } else { bytes.as_slice() };
    value[32 - bytes.len()..].copy_from_slice(bytes);
    value
}

#[test]
fn t007_ssh_signing_and_unauthorized_key_material() {
    let dir = directory();
    let mut store = init(&vault(&dir));
    let ed = new(&mut store, KeyAlgorithm::Ed25519, "ed");
    let p256 = new(&mut store, KeyAlgorithm::EcdsaP256, "p256");
    let message = b"synthetic payload";
    let mut public = ed.public_key.as_slice();
    assert_eq!(string(&mut public), b"ssh-ed25519");
    let verifying = ed25519_dalek::VerifyingKey::from_bytes(&string(&mut public).try_into().unwrap()).unwrap();
    let signature = store.sign(ed.id, SshSignatureAlgorithm::Ed25519, message).unwrap();
    let mut wire = signature.0.as_slice();
    assert_eq!(string(&mut wire), b"ssh-ed25519");
    verifying.verify(message, &ed25519_dalek::Signature::from_slice(&string(&mut wire)).unwrap()).unwrap();
    assert!(wire.is_empty());
    let mut public = p256.public_key.as_slice();
    assert_eq!(string(&mut public), b"ecdsa-sha2-nistp256");
    assert_eq!(string(&mut public), b"nistp256");
    let verifying = p256::ecdsa::VerifyingKey::from_sec1_bytes(&string(&mut public)).unwrap();
    let signature = store.sign(p256.id, SshSignatureAlgorithm::EcdsaP256, message).unwrap();
    let mut wire = signature.0.as_slice();
    assert_eq!(string(&mut wire), b"ecdsa-sha2-nistp256");
    let fields = string(&mut wire);
    let mut fields = fields.as_slice();
    verifying.verify(message, &p256::ecdsa::Signature::from_scalars(scalar(&mut fields), scalar(&mut fields)).unwrap()).unwrap();
    assert!(wire.is_empty() && fields.is_empty());
    assert_eq!(store.list_keys().unwrap(), vec![ed, p256]);
    let id = store.list_keys().unwrap()[0].id;
    assert!(matches!(store.sign(id, SshSignatureAlgorithm::EcdsaP256, message), Err(KeyError::AlgorithmMismatch)));
    assert!(matches!(store.sign(KeyId([0; 16]), SshSignatureAlgorithm::Ed25519, message), Err(KeyError::NotFound)));
    store.delete_key(id).unwrap();
    assert!(matches!(store.sign(id, SshSignatureAlgorithm::Ed25519, message), Err(KeyError::NotFound)));
}

#[test]
fn t008_export_has_no_filesystem_side_effects() {
    let dir = directory();
    let path = vault(&dir);
    let mut store = init(&path);
    let info = new(&mut store, KeyAlgorithm::Ed25519, "key");
    let inventory = || {
        let mut entries: Vec<_> = fs::read_dir(dir.path()).unwrap().map(|item| {
            let item = item.unwrap();
            (item.file_name(), fs::read(item.path()).unwrap(), item.metadata().unwrap().modified().unwrap())
        }).collect();
        entries.sort_by(|left, right| left.0.cmp(&right.0));
        entries
    };
    let before = inventory();
    let bytes = store.export_keys(ExportSelection::All, pass(PACK_PASS)).unwrap();
    assert_eq!(codec::decode_bundle(&bytes, PACK_PASS).unwrap().snapshot.entries.len(), 1);
    assert!(matches!(store.export_keys(ExportSelection::Ids(vec![info.id, info.id]), pass(PACK_PASS)), Err(KeyError::InvalidInput)));
    assert!(matches!(store.export_keys(ExportSelection::Ids(vec![KeyId([0; 16])]), pass(PACK_PASS)), Err(KeyError::NotFound)));
    store.snapshot.entries[0].wrapped[12] ^= 1;
    assert!(matches!(store.export_keys(ExportSelection::All, pass(PACK_PASS)), Err(KeyError::InvalidFormat)));
    assert_eq!(inventory(), before);
}

#[test]
fn t009_managed_metadata_and_expiry() {
    let dir = directory();
    let path = vault(&dir);
    let mut store = init(&path);
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
    let info = store
        .create_managed_key(KeyAlgorithm::Ed25519, NewManagedKeyMetadata {
            comment: Some("deploy".into()),
            purpose: Some("ssh-auth".into()),
            expires: Some(now + 60),
        })
        .unwrap();
    assert!(info.alias.starts_with("key-"));
    assert_eq!(info.alias, format!("key-{}", info.id.to_hex()));
    assert_eq!(info.comment.as_deref(), Some("deploy"));
    assert_eq!(info.purpose.as_deref(), Some("ssh-auth"));
    assert_eq!(info.expires, Some(now + 60));
    assert!(info.created >= now);
    assert_eq!(store.get_key(info.id).unwrap(), info);
    store.sign_at(info.id, SshSignatureAlgorithm::Ed25519, b"before", now + 59).unwrap();
    assert!(matches!(
        store.sign_at(info.id, SshSignatureAlgorithm::Ed25519, b"boundary", now + 60),
        Err(KeyError::Expired)
    ));
    assert!(matches!(
        store.create_managed_key(KeyAlgorithm::Ed25519, NewManagedKeyMetadata {
            comment: None,
            purpose: Some("bad\npurpose".into()),
            expires: None,
        }),
        Err(KeyError::InvalidInput)
    ));
    let other = store
        .create_managed_key(KeyAlgorithm::EcdsaP256, NewManagedKeyMetadata {
            comment: None,
            purpose: None,
            expires: None,
        })
        .unwrap();
    assert_eq!(other.expires, None);
    assert_eq!(other.purpose, None);
    assert_ne!(other.id, info.id);
    drop(store);
    let store = reopen(&path);
    assert_eq!(store.get_key(info.id).unwrap(), info);
    assert_eq!(store.get_key(other.id).unwrap().alias, other.alias);
}

#[test]
fn t010_old_format_rejected() {
    let dir = directory();
    let path = vault(&dir);
    let mut store = init(&path);
    store
        .create_managed_key(KeyAlgorithm::Ed25519, NewManagedKeyMetadata {
            comment: None,
            purpose: None,
            expires: None,
        })
        .unwrap();
    let bundle = store.export_keys(ExportSelection::All, pass(PACK_PASS)).unwrap();
    drop(store);

    let mut vault_bytes = fs::read(&path).unwrap();
    assert_eq!(vault_bytes[4], 3);
    vault_bytes[4] = 2;
    fs::write(&path, &vault_bytes).unwrap();
    assert!(matches!(
        KeyStore::load_local_keys(&path, LoadMode::OpenExisting, pass(STORE_PASS)),
        Err(KeyError::InvalidFormat)
    ));
    assert_eq!(fs::read(&path).unwrap(), vault_bytes);

    let mut old_bundle = bundle.clone();
    assert_eq!(old_bundle[4], 2);
    old_bundle[4] = 1;
    assert!(matches!(codec::decode_bundle(&old_bundle, PACK_PASS), Err(KeyError::InvalidFormat)));
}
