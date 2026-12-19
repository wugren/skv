use super::*;

fn kdf() -> KdfParams {
    KdfParams::from_memory_kib(1024).unwrap()
}

// Only identity fields participate in selection. No private material or disk IO.
fn entry(n: usize) -> SealedKeyEntry {
    SealedKeyEntry {
        id: KeyId((n as u128).to_be_bytes()),
        algo: KeyAlgorithm::Ed25519,
        alias: format!("key-{n}"),
        public: n.to_be_bytes().to_vec(),
        wrapped: vec![],
        sealed: vec![],
        created: 0,
        comment: None,
        purpose: None,
        expires: None,
    }
}

#[test]
fn restore_selection_matches_public_key_and_keeps_local_config() {
    let mut store = KeyStore::initialize_deferred(Path::new("vault.skv"), secret(), kdf()).unwrap();
    let mut local = entry(1);
    local.comment = Some("local".into());
    store.snapshot.entries.push(local.clone());
    let mut same = entry(2);
    same.public.clone_from(&local.public);
    same.comment = Some("backup".into());
    let incoming = [same, entry(3)];
    let missing = store.missing_entries(&incoming).unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].id, incoming[1].id);
    assert_eq!(store.get_key(local.id).unwrap().comment, local.comment);
}

#[test]
fn restore_selection_capacity_counts_only_missing_keys() {
    let mut store = KeyStore::initialize_deferred(Path::new("vault.skv"), secret(), kdf()).unwrap();
    store.snapshot.entries = (0..MAX_KEYS - 1).map(entry).collect();
    let incoming = [entry(0), entry(MAX_KEYS), entry(MAX_KEYS + 1)];
    assert_eq!(store.missing_entries(&incoming[..2]).unwrap().len(), 1);
    assert!(matches!(store.missing_entries(&incoming), Err(KeyError::TooLarge)));
    store.snapshot.entries.push(entry(MAX_KEYS));
    assert!(store.missing_entries(&incoming[..2]).unwrap().is_empty());
}

#[test]
fn restore_conflicts_never_partially_commit() {
    let dir = private_directory();
    let path = dir.path().join("vault.skv");
    let mut store = KeyStore::initialize_deferred(&path, secret(), kdf()).unwrap();
    for alias in ["keep", "other", "revoked"] {
        store.create_key(KeyAlgorithm::Ed25519, NewKeyMetadata {
            alias: alias.into(), comment: None,
        }).unwrap();
    }
    let keep = store.snapshot.entries[0].clone();
    let other = store.snapshot.entries[1].clone();
    let revoked = store.snapshot.entries[2].clone();
    store.delete_key(revoked.id).unwrap();
    let before = store.list_keys().unwrap();
    let make_entry = |id, alias: &str, original: Option<&SealedKeyEntry>| {
        let mut key = keep.clone();
        let master = &store.secrets.master;
        let private = match original {
            Some(source) => codec::open_private(source, master).unwrap(),
            None => c::make_private(key.algo).unwrap(),
        };
        key.id = id;
        key.alias = alias.into();
        key.public = c::public_blob(key.algo, &private).unwrap();
        codec::seal(&mut key, master, &private).unwrap();
        key
    };
    let new_key = make_entry(KeyId([1; 16]), "new", None);
    let unused = KeyId([2; 16]);
    let package = |second| codec::encode_bundle(
        &[&new_key, second], &store.secrets.master, PASS, kdf(),
    ).unwrap();
    let conflicts = [
        make_entry(other.id, "different", None),
        make_entry(unused, &other.alias, None),
        make_entry(revoked.id, "different", None),
        make_entry(unused, "different", Some(&revoked)),
        make_entry(other.id, "different", Some(&keep)),
        make_entry(unused, &other.alias, Some(&keep)),
        make_entry(revoked.id, "different", Some(&keep)),
    ];
    let packages: Vec<_> = conflicts.iter().map(package).collect();
    let duplicate = make_entry(unused, "different", Some(&keep));
    let mixed = package(&duplicate);
    for bytes in packages {
        assert!(matches!(store.import_bundle_bytes(&bytes, secret()), Err(KeyError::Conflict)));
        assert_eq!(store.list_keys().unwrap(), before);
    }
    drop(store);
    let mut reopened = KeyStore::load_local_keys(&path, LoadMode::OpenExisting, secret()).unwrap();
    assert_eq!(reopened.list_keys().unwrap(), before);
    let added = reopened.import_bundle_bytes(&mixed, secret()).unwrap();
    assert_eq!(added.len(), 1);
    assert_eq!(added[0].id, new_key.id);
    assert_eq!(reopened.get_key(keep.id).unwrap(), before[0]);
}
