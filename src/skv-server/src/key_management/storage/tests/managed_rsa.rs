use super::*;
use crate::key_management::openssh;
use base64::{Engine, engine::general_purpose::{STANDARD, STANDARD_NO_PAD}};
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

fn keygen(dir: &Path, args: &[&str]) -> Vec<u8> {
    let out = Command::new("ssh-keygen").current_dir(dir).args(args)
        .stdin(Stdio::null()).output().unwrap();
    assert!(out.status.success(), "synthetic ssh-keygen call failed");
    out.stdout
}

fn fixture(bits: usize, password: &str) -> (PrivateDirectory, Zeroizing<Vec<u8>>, Vec<u8>) {
    let dir = private_directory();
    keygen(dir.path(), &[
        "-q", "-t", "rsa", "-b", &bits.to_string(), "-a", "1",
        "-N", password, "-C", "synthetic", "-f", "fixture",
    ]);
    let text = Zeroizing::new(fs::read(dir.path().join("fixture")).unwrap());
    let public = public_blob(&fs::read(dir.path().join("fixture.pub")).unwrap());
    (dir, text, public)
}

fn public_blob(line: &[u8]) -> Vec<u8> {
    let mut parts = std::str::from_utf8(line).unwrap().split_whitespace();
    assert_eq!(parts.next(), Some("ssh-rsa"));
    STANDARD.decode(parts.next().unwrap()).unwrap()
}

fn roundtrip(dir: &Path, key: &PlainPrivateKey, expected: &[u8], bits: usize) {
    let public = c::public_blob(KeyAlgorithm::Rsa, key).unwrap();
    assert_eq!(public, expected);
    let text = openssh::encode(KeyAlgorithm::Rsa, key, &public, "synthetic").unwrap();
    let (algo, restored) = openssh::parse(&text).unwrap();
    assert_eq!(algo, KeyAlgorithm::Rsa);
    assert_eq!(c::public_blob(algo, &restored).unwrap(), expected);
    // Reuse ssh-keygen's private file permissions and verify independently.
    fs::write(dir.join("fixture"), &*text).unwrap();
    let line = keygen(dir, &["-y", "-P", "", "-f", "fixture"]);
    assert_eq!(public_blob(&line), expected);
    fs::write(dir.join("fixture.pub"), line).unwrap();
    let report = keygen(dir, &["-l", "-E", "sha256", "-f", "fixture.pub"]);
    let fingerprint = STANDARD_NO_PAD.encode(c::digest(expected));
    assert!(String::from_utf8(report).unwrap().starts_with(&format!("{bits} SHA256:{fingerprint} ")));
}

#[test]
fn t055_unit_roundtrip() {
    for bits in [2048, 3072, 4096] {
        let (dir, text, public) = fixture(bits, "");
        let (algo, key) = openssh::parse(&text).unwrap();
        assert_eq!(algo, KeyAlgorithm::Rsa);
        roundtrip(dir.path(), &key, &public, bits);
        if bits == 3072 {
            let generated = c::make_private(algo).unwrap();
            let fresh = c::public_blob(algo, &generated).unwrap();
            assert_ne!(fresh, public);
            roundtrip(dir.path(), &generated, &fresh, 3072);
        }
    }
}

fn armor(raw: &[u8]) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(128 + raw.len() * 2));
    text.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\n");
    STANDARD.encode_string(raw, &mut text);
    text.push_str("\n-----END OPENSSH PRIVATE KEY-----\n");
    text
}

fn field(raw: &[u8], offset: usize) -> std::ops::Range<usize> {
    let n = u32::from_be_bytes(raw[offset..offset + 4].try_into().unwrap()) as usize;
    offset + 4..offset + 4 + n
}

#[test]
fn t055_unit_rejections() {
    for (bits, password) in [(1024, ""), (2048, "demo-only")] {
        let (_, text, _) = fixture(bits, password);
        assert!(matches!(openssh::parse(&text), Err(KeyError::InvalidFormat)));
    }
    let (_, text, _) = fixture(2048, "");
    let mut oversized = text.clone();
    oversized.resize(16 * 1024 + 1, b' ');
    assert!(matches!(openssh::parse(&oversized), Err(KeyError::TooLarge)));
    assert!(openssh::parse(&text[..text.len() / 2]).is_err());
    let mut body = Zeroizing::new(String::with_capacity(text.len()));
    for line in std::str::from_utf8(&text).unwrap().lines().filter(|s| !s.starts_with('-')) {
        body.push_str(line);
    }
    let raw = Zeroizing::new(STANDARD.decode(body.as_bytes()).unwrap());
    let outer = field(&raw, 39);
    let private = field(&raw, outer.end);
    let name = field(&raw, private.start + 8);
    let modulus = field(&raw, name.end);
    let mut offsets = vec![outer.end - 1, private.start, name.start, modulus.start];
    let mut cursor = name.end;
    for _ in 0..6 {
        let component = field(&raw, cursor);
        offsets.push(component.end - 1);
        cursor = component.end;
    }
    // Invalidate a leading sign byte, number, inner/outer identity, length,
    // check word, component or alignment independently of Base64 decoding.
    for pos in offsets.into_iter().chain([name.end, raw.len() - 1]) {
        let mut bad = raw.clone();
        if pos == raw.len() - 1 {
            bad[pos] = 0; // forbidden NUL comment or malformed final padding
        } else {
            bad[pos] ^= 1;
        }
        assert!(matches!(openssh::parse(armor(&bad).as_bytes()), Err(KeyError::InvalidFormat)));
    }
}

fn kdf() -> KdfParams { KdfParams::from_memory_kib(1024).unwrap() }

fn store_at(path: &Path) -> KeyStore {
    KeyStore::initialize_deferred(path, secret(), kdf()).unwrap()
}

fn metadata() -> NewManagedKeyMetadata {
    NewManagedKeyMetadata {
        comment: Some("x".repeat(MAX_COMMENT)), purpose: Some("demo".into()), expires: None,
    }
}

fn backup(store: &KeyStore) -> Vec<u8> {
    store.export_keys_with_kdf(ExportSelection::All, secret(), kdf()).unwrap()
}

fn prove_identities(store: &KeyStore, expected: &[KeyInfo]) {
    assert_eq!(store.list_keys().unwrap(), expected);
    for info in expected {
        let algo = SshSignatureAlgorithm::for_key(info.algorithm);
        store.sign(info.id, algo, b"after restore").unwrap();
        let text = store.private_openssh(info.id).unwrap();
        let (kind, key) = openssh::parse(&text).unwrap();
        assert_eq!(kind, info.algorithm);
        assert_eq!(c::public_blob(kind, &key).unwrap(), info.public_key);
    }
}

#[test]
fn t055_dv_mixed() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let mut store = store_at(&path);
    for algo in [KeyAlgorithm::Ed25519, KeyAlgorithm::EcdsaP256] {
        store.create_managed_key(algo, metadata()).unwrap();
    }
    let legacy = store.list_keys().unwrap();
    let snapshot = fs::read(&path).unwrap();
    let old = backup(&store);
    assert!(snapshot.starts_with(b"SKV2\x03\0\0\0"));
    assert!(old.starts_with(b"SKVX\x02\0\0\0"));
    let retained = store.snapshot.entries.clone();
    assert!(retained.iter().all(|e| e.sealed.len() == 60 && e.wrapped.len() == 60));
    drop(store);
    let mut store = KeyStore::open_local(&path, secret()).unwrap();
    prove_identities(&store, &legacy);
    assert!(fs::read(&path).unwrap() == snapshot);

    let (_, text, public) = fixture(4096, "");
    let rsa = store.import_managed_key(&text, metadata()).unwrap();
    assert_eq!(rsa.public_key, public);
    let mixed = store.list_keys().unwrap();
    let package = backup(&store);
    let disk = fs::read(&path).unwrap();
    let (KeyAlgorithm::Rsa, PlainPrivateKey::Rsa(key)) = openssh::parse(&text).unwrap()
        else { panic!("expected an RSA key"); };
    use ::rsa::traits::PrivateKeyParts;
    let exponent = Zeroizing::new(key.d().to_be_bytes());
    for bytes in [&disk, &package] {
        assert!(!bytes.windows(exponent.len()).any(|part| part == &**exponent));
    }
    drop(store);
    let store = KeyStore::open_local(&path, secret()).unwrap();
    prove_identities(&store, &mixed);
    for (prior, now) in retained.iter().zip(&store.snapshot.entries) {
        assert!(now.wrapped == prior.wrapped && now.sealed == prior.sealed);
    }
    let restore = private_directory();
    let destination = restore.path().join("vault.skv");
    let mut recovered = store_at(&destination);
    assert_eq!(recovered.import_bundle_bytes(&old, secret()).unwrap(), legacy);
    prove_identities(&recovered, &legacy);
    assert_eq!(recovered.import_bundle_bytes(&package, secret()).unwrap(), vec![rsa]);
    let before = fs::read(&destination).unwrap();
    assert!(recovered.import_bundle_bytes(&package, secret()).unwrap().is_empty());
    assert!(fs::read(&destination).unwrap() == before);
    drop(recovered);
    prove_identities(&KeyStore::open_local(&destination, secret()).unwrap(), &mixed);
}

#[test]
fn t055_dv_rollback() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let mut store = store_at(&path);
    let retained = store.create_managed_key(KeyAlgorithm::Ed25519, metadata()).unwrap();
    let rollback = backup(&store);
    let disk = fs::read(&path).unwrap();
    let guard = fs::read(dir.path().join("vault.guard")).unwrap();
    let origin = private_directory();
    let mut source = store_at(&origin.path().join("vault.skv"));
    let (_, text, _) = fixture(2048, "");
    let rsa = source.import_managed_key(&text, metadata()).unwrap();
    let bundle = backup(&source);
    let mut broken = source.snapshot.entries[0].clone();
    broken.sealed[12] ^= 1;
    // Keep the package MAC and DEK wrapping valid to reach entry validation.
    let damaged = codec::encode_bundle(&[&broken], &source.secrets.master, PASS, kdf()).unwrap();
    assert!(matches!(store.import_bundle_bytes(&damaged, secret()), Err(KeyError::InvalidFormat)));
    assert!(matches!(store.import_bundle_bytes(&bundle, LocalSecret::new(b"wrong".to_vec())),
        Err(KeyError::InvalidCredential)));
    let obstacle = dir.path().join(".vault.guard.stage");
    fs::create_dir(&obstacle).unwrap();
    assert!(matches!(store.import_bundle_bytes(&bundle, secret()),
        Err(KeyError::Io(_) | KeyError::UnsupportedStorage)));
    fs::remove_dir(obstacle).unwrap();
    assert!(fs::read(&path).unwrap() == disk);
    assert!(fs::read(dir.path().join("vault.guard")).unwrap() == guard);
    assert!(!dir.path().join("vault.txn").exists());
    prove_identities(&store, std::slice::from_ref(&retained));

    // A published decision must be recovered completely on the next open.
    FAIL_INSTALL_INDEX.with(|index| index.set(Some(1)));
    assert!(matches!(store.import_bundle_bytes(&bundle, secret()), Err(KeyError::CommitUncertain)));
    assert!(matches!(store.list_keys(), Err(KeyError::RecoveryRequired)));
    drop(store);
    let mut store = KeyStore::open_local(&path, secret()).unwrap();
    prove_identities(&store, &[retained.clone(), rsa]);
    let mixed = fs::read(&path).unwrap();
    assert!(matches!(store.import_bundle_bytes(&damaged, secret()), Err(KeyError::InvalidFormat)));
    assert!(fs::read(&path).unwrap() == mixed);
    assert!(!dir.path().join("vault.txn").exists());

    // A correctly authenticated but unknown algorithm must fail closed.
    let mut unknown = mixed.clone();
    let start = unknown.windows(7).position(|w| w == b"ssh-rsa").unwrap();
    unknown[start..start + 7].copy_from_slice(b"ssh-zzz");
    let tag = unknown.len() - 32;
    let master = &store.secrets.master;
    let mac = c::mac(&c::domain_key(master, b"file-mac"), &unknown[..tag]);
    unknown[tag..].copy_from_slice(&mac);
    assert!(matches!(codec::open_vault(&unknown, PASS), Err(KeyError::InvalidFormat)));
    let safe = private_directory();
    let mut prior = store_at(&safe.path().join("vault.skv"));
    prior.import_bundle_bytes(&rollback, secret()).unwrap();
    prove_identities(&prior, &[retained]);
    assert!(fs::read(&path).unwrap() == mixed);
}
