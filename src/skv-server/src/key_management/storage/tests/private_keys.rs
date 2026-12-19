use super::*;
use crate::key_management::{openssh, summary};
use base64::{Engine, engine::general_purpose::{STANDARD, STANDARD_NO_PAD}};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const FIXED: [KeyAlgorithm; 2] = [KeyAlgorithm::Ed25519, KeyAlgorithm::EcdsaP256];

// Independent OpenSSH wire fixtures. All secret inputs are synthetic.
fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
}

fn parts(algo: KeyAlgorithm, seed: &[u8; 32]) -> (Vec<u8>, Zeroizing<Vec<u8>>) {
    let mut public = Vec::new();
    let mut private = Zeroizing::new(Vec::with_capacity(64));
    match algo {
        KeyAlgorithm::Ed25519 => {
            field(&mut public, b"ssh-ed25519");
            let key = ed25519_dalek::SigningKey::from_bytes(seed).verifying_key();
            field(&mut public, key.as_bytes());
            private.extend_from_slice(seed);
            private.extend_from_slice(key.as_bytes());
        }
        KeyAlgorithm::EcdsaP256 => {
            field(&mut public, b"ecdsa-sha2-nistp256");
            field(&mut public, b"nistp256");
            let key = p256::SecretKey::from_slice(seed).unwrap().public_key();
            field(&mut public, key.to_encoded_point(false).as_bytes());
            let first = seed.iter().position(|&b| b != 0).unwrap();
            if seed[first] >= 128 { private.push(0); }
            private.extend_from_slice(&seed[first..]);
        }
        KeyAlgorithm::Rsa => unreachable!("RSA fixtures use ssh-keygen"),
    }
    (public, private)
}

fn record(public: &[u8], private: &[u8], comment: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut raw = Zeroizing::new(Vec::with_capacity(512 + comment.len()));
    raw.extend_from_slice(b"openssh-key-v1\0");
    field(&mut raw, b"none");
    field(&mut raw, b"none");
    field(&mut raw, b"");
    raw.extend_from_slice(&1u32.to_be_bytes());
    field(&mut raw, public);
    let mut inner = Zeroizing::new(Vec::with_capacity(256 + comment.len()));
    inner.extend_from_slice(&[42; 8]);
    inner.extend_from_slice(public);
    field(&mut inner, private);
    field(&mut inner, comment);
    for n in 1..=7 {
        if inner.len() % 8 == 0 { break; }
        inner.push(n);
    }
    field(&mut raw, &inner);
    raw
}

fn armor(raw: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut text = Zeroizing::new(String::with_capacity(128 + raw.len() * 2));
    text.push_str("-----BEGIN OPENSSH PRIVATE KEY-----\r\n");
    STANDARD.encode_string(raw, &mut text);
    text.push_str("\r\n-----END OPENSSH PRIVATE KEY-----\r\n");
    Zeroizing::new(std::mem::take(&mut *text).into_bytes())
}

fn fixture(algo: KeyAlgorithm) -> Zeroizing<Vec<u8>> {
    let (public, private) = parts(algo, &[0x91; 32]);
    armor(&record(&public, &private, b"ignored file comment"))
}

fn invalid(bytes: &[u8]) {
    assert!(matches!(openssh::parse(bytes), Err(KeyError::InvalidFormat)));
}

#[test]
fn t049_unit_openssh_records() {
    for algo in FIXED {
        let mut short = [0; 32];
        short[31] = 1;
        for seed in [[0x91; 32], short] {
            let (public, private) = parts(algo, &seed);
            let (kind, parsed) = openssh::parse(&armor(&record(&public, &private, b""))).unwrap();
            assert_eq!(kind, algo);
            assert!(matches!(&parsed, PlainPrivateKey::Fixed(key) if **key == seed));
            let derived = c::public_blob(kind, &parsed).unwrap();
            assert!(derived == public);
            let expected = format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(&public)));
            let entry = SealedKeyEntry {
                id: KeyId([0; 16]), algo: kind, public: derived, alias: "fixture".into(),
                sealed: vec![], wrapped: vec![], created: 1, expires: None, purpose: None, comment: None,
            };
            assert_eq!(summary(&entry).fingerprint, expected);
        }
    }
    let (ed, key) = parts(KeyAlgorithm::Ed25519, &[0x91; 32]);
    let raw = record(&ed, &key, b"");
    let text = armor(&raw);
    invalid(b"");
    invalid(b"SKVX");
    invalid(&ed);
    invalid(&text[..text.len() - 10]);
    let mut trailing = text.clone();
    trailing.push(b'x');
    invalid(&trailing);
    let mut bad64 = text.clone();
    bad64[40] = b'!';
    invalid(&bad64);
    for len in 0..raw.len() {
        invalid(&armor(&raw[..len]));
    }
    let mut extra = raw.clone();
    extra.push(0);
    invalid(&armor(&extra));
    let outer = 43; // magic, cipher, KDF, options, count, public length
    let check = outer + ed.len() + 4;
    let inner = check + 8;
    let secret_start = inner + ed.len() + 4;
    for offset in [
        0, 19, 27, 34, 38, 39, outer + 20, check, inner + 20, secret_start,
        secret_start + 32, secret_start + 64, raw.len() - 1,
    ] {
        let mut broken = raw.clone();
        broken[offset] ^= 1;
        invalid(&armor(&broken));
    }
    let mut encrypted = raw.clone();
    encrypted[19..23].copy_from_slice(b"aesX");
    encrypted[27..31].copy_from_slice(b"kdfX");
    invalid(&armor(&encrypted));
    for name in ["ssh-rsa", "ssh-dss", "ecdsa-sha2-nistp384", "sk-ssh-ed25519@openssh.com"] {
        let mut unsupported = Vec::new();
        field(&mut unsupported, name.as_bytes());
        field(&mut unsupported, &key[32..]);
        invalid(&armor(&record(&unsupported, &key, b"")));
    }
    let (mut ec, scalar) = parts(KeyAlgorithm::EcdsaP256, &[0x91; 32]);
    for bad in [&[][..], &[0], &[0, 1], &[0x80], &scalar[1..], &[1; 33], &[0x7f; 32]] {
        invalid(&armor(&record(&ec, bad, b"")));
    }
    let mut overflow = [0xff; 33];
    overflow[0] = 0;
    invalid(&armor(&record(&ec, &overflow, b"")));
    ec[34] ^= 1; // incorrect curve in both public blobs
    invalid(&armor(&record(&ec, &scalar, b"")));
    invalid(&armor(&record(&ed, &key, b"bad\0comment")));
    let mut aligned = record(&ed, &key, b"abcde");
    for padding in [0u8, 8, 16] {
        let len = (aligned.len() - check) as u32;
        aligned[check - 4..check].copy_from_slice(&len.to_be_bytes());
        if padding > 8 {
            invalid(&armor(&aligned));
        } else {
            assert!(openssh::parse(&armor(&aligned)).is_ok());
        }
        aligned.extend(padding + 1..=padding + 8);
    }
    let mut limit = armor(&record(&ed, &key, &vec![b'x'; 11900]));
    while limit.len() < 16384 {
        let offset = 40 + (16384 - limit.len()) * 2;
        limit.insert(offset, b'\n');
    }
    assert_eq!(limit.len(), 16384);
    assert!(openssh::parse(&limit).is_ok());
    limit.push(b' ');
    assert!(matches!(openssh::parse(&limit), Err(KeyError::TooLarge)));
}

fn store_at(path: &Path) -> KeyStore {
    KeyStore::initialize_deferred(path, secret(), KdfParams::from_memory_kib(1024).unwrap()).unwrap()
}

fn metadata() -> NewManagedKeyMetadata {
    NewManagedKeyMetadata {
        comment: Some("managed 注释".into()),
        purpose: Some("synthetic".into()),
        expires: Some(4_000_000_000),
    }
}

#[test]
fn t049_dv_import_restart() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let mut store = store_at(&path);
    let old = store.create_managed_key(KeyAlgorithm::Ed25519, metadata()).unwrap();
    let prior = store.snapshot.entries[0].clone();
    let keys = FIXED.map(|algo| {
        let key = store.import_managed_key(&fixture(algo), metadata()).unwrap();
        let (expected, _) = parts(algo, &[0x91; 32]);
        assert_eq!(key.algorithm, algo);
        assert_eq!(key.public_key, expected);
        assert_ne!(key.id, old.id);
        assert_eq!(key.alias, format!("key-{}", key.id.to_hex()));
        assert_eq!(key.comment, metadata().comment);
        assert_eq!(key.purpose, metadata().purpose);
        assert_eq!(key.expires, metadata().expires);
        key
    });
    assert_ne!(keys[0].id, keys[1].id);
    drop(store);
    let vault = fs::read(&path).unwrap();
    assert!(vault.starts_with(b"SKV2\x03\0\0\0"));
    assert!(!vault.windows(32).any(|window| window == [0x91; 32]));
    assert!(!vault.windows(15).any(|window| window == b"openssh-key-v1\0"));
    assert!(fs::read(dir.path().join("vault.guard")).unwrap().starts_with(b"SKVG\x01"));
    let reopened = KeyStore::open_local(&path, secret()).unwrap();
    assert_eq!(reopened.get_key(old.id).unwrap(), old);
    assert!(reopened.snapshot.entries[0].wrapped == prior.wrapped);
    assert!(reopened.snapshot.entries[0].sealed == prior.sealed);
    for key in keys {
        assert_eq!(reopened.get_key(key.id).unwrap(), key);
        let algorithm = SshSignatureAlgorithm::for_key(key.algorithm);
        let challenge = b"synthetic signing after restart";
        let proof = reopened.sign(key.id, algorithm, challenge).unwrap();
        let seed = PlainPrivateKey::Fixed(Zeroizing::new([0x91; 32]));
        let expected = c::ssh_sign(algorithm, &seed, challenge).unwrap();
        assert!(proof == expected);
    }
}

#[test]
fn t049_dv_import_rejections() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let mut store = store_at(&path);
    let ed = fixture(KeyAlgorithm::Ed25519);
    let ec = fixture(KeyAlgorithm::EcdsaP256);
    let live = store.import_managed_key(&ed, metadata()).unwrap();
    let gone = store.import_managed_key(&ec, metadata()).unwrap();
    store.delete_key(gone.id).unwrap();
    let before = store.list_keys().unwrap();
    let tombstones = store.guard.revoked.clone();
    let vault = fs::read(&path).unwrap();
    let guard = fs::read(dir.path().join("vault.guard")).unwrap();

    let (public, private) = parts(KeyAlgorithm::Ed25519, &[0x12; 32]);
    let fresh = armor(&record(&public, &private, b""));
    for duplicate in [&ed, &ec] {
        let mut fields = metadata();
        fields.comment = None;
        assert!(matches!(store.import_managed_key(duplicate, fields), Err(KeyError::Conflict)));
    }
    assert!(matches!(store.import_managed_key(b"invalid", metadata()), Err(KeyError::InvalidFormat)));
    for bad in [
        NewManagedKeyMetadata { purpose: Some("bad\npurpose".into()), ..metadata() },
        NewManagedKeyMetadata { comment: Some("a".repeat(MAX_COMMENT + 1)), ..metadata() },
    ] {
        assert!(matches!(store.import_managed_key(&fresh, bad), Err(KeyError::InvalidInput)));
    }
    // Force collisions below random ID/alias allocation, using the same insert path.
    for (id, alias) in [
        (live.id, "unused".to_owned()),
        (gone.id, "unused".to_owned()),
        (KeyId([0x42; 16]), live.alias.clone()),
    ] {
        let (algo, material) = openssh::parse(&fresh).unwrap();
        assert!(matches!(
            store.insert_key(algo, id, alias, metadata(), Some(material)),
            Err(KeyError::Conflict)
        ));
    }
    let template = store.snapshot.entries[0].clone();
    store.snapshot.entries.resize(MAX_KEYS, template);
    assert!(matches!(store.import_managed_key(&fresh, metadata()), Err(KeyError::TooLarge)));
    assert_eq!(store.snapshot.entries.len(), MAX_KEYS);
    store.snapshot.entries.truncate(1);

    // Block staging cleanup before a durable transaction intent can exist.
    let obstacle = dir.path().join(".vault.guard.stage");
    fs::create_dir(&obstacle).unwrap();
    assert!(matches!(
        store.import_managed_key(&fresh, metadata()),
        Err(KeyError::Io(_) | KeyError::UnsupportedStorage)
    ));
    fs::remove_dir(obstacle).unwrap();
    assert_eq!(store.list_keys().unwrap(), before);
    assert!(store.guard.revoked == tombstones);
    assert!(fs::read(&path).unwrap() == vault);
    assert!(fs::read(dir.path().join("vault.guard")).unwrap() == guard);
    for file in [INTENT, INTENT_STAGE, TARGETS[0].1, TARGETS[1].1] {
        assert!(!dir.path().join(file).exists());
    }
    drop(store);
    let reopened = KeyStore::open_local(&path, secret()).unwrap();
    assert_eq!(reopened.list_keys().unwrap(), before);
    assert!(reopened.guard.revoked == tombstones);
}

// Require automatic cleanup on every return path. Check explicit erasure
// while allocations are still live, never inspect memory after deallocation.
fn erase<T: ZeroizeOnDrop + Zeroize>(value: &mut T) {
    value.zeroize();
}

#[test]
fn t049_dv_private_view() {
    let dir = private_directory();
    let mut store = store_at(&dir.path().join("vault.skv"));
    assert!(matches!(store.private_openssh(KeyId([0; 16])), Err(KeyError::NotFound)));
    for algo in FIXED {
        let mut expired = metadata();
        expired.expires = Some(1);
        let imported = store.import_managed_key(&fixture(algo), expired).unwrap();
        assert!(matches!(
            store.sign(imported.id, SshSignatureAlgorithm::for_key(algo), b"expired"),
            Err(KeyError::Expired)
        ));
        let generated = store.create_managed_key(algo, NewManagedKeyMetadata {
            comment: None, purpose: None, expires: None,
        }).unwrap();
        for info in [imported, generated] {
            let mut text = store.private_openssh(info.id).unwrap();
            let (kind, PlainPrivateKey::Fixed(mut seed)) = openssh::parse(&text).unwrap()
                else { panic!("expected fixed-size key"); };
            assert_eq!(kind, algo);
            let (public, private) = parts(kind, &seed);
            assert!(public == info.public_key);
            let comment = info.comment.as_deref().unwrap_or_default();
            let mut expected = record(&public, &private, comment.as_bytes());
            let encoded = std::str::from_utf8(&text).unwrap()
                .strip_prefix("-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap()
                .strip_suffix("-----END OPENSSH PRIVATE KEY-----\n").unwrap();
            let mut base64 = Zeroizing::new(Vec::with_capacity(encoded.len()));
            for line in encoded.lines() {
                assert!((1..=70).contains(&line.len()));
                base64.extend_from_slice(line.as_bytes());
            }
            let mut actual = Zeroizing::new(vec![0; base64.len()]);
            let len = STANDARD.decode_slice(&*base64, &mut actual).unwrap();
            let start = 43 + public.len() + 4;
            assert!(actual[start..start + 4] == actual[start + 4..start + 8]);
            expected[start..start + 8].copy_from_slice(&actual[start..start + 8]);
            assert!(actual[..len] == expected[..]);
            erase(&mut seed);
            assert!(seed.iter().all(|b| *b == 0));
            erase(&mut text);
            assert!(text.is_empty());

            let index = store.snapshot.entries.iter().position(|e| e.id == info.id).unwrap();
            store.snapshot.entries[index].sealed[15] ^= 1;
            let err = store.private_openssh(info.id).err().unwrap();
            assert_eq!(format!("{err:?} / {err}"), "InvalidFormat / InvalidFormat");
            store.snapshot.entries[index].sealed[15] ^= 1;
            store.delete_key(info.id).unwrap();
            assert!(matches!(store.private_openssh(info.id), Err(KeyError::NotFound)));
        }
    }
}
