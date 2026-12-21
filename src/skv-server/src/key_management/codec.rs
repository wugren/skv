use super::{crypto as c, memory::LockedMaster, rsa, types::*};
use minicbor::{Decoder, Encoder};
use std::collections::HashSet;

const VAULT: &[u8; 4] = b"SKV2";
const EXPORT: &[u8; 4] = b"SKVX";
const GUARD: &[u8; 4] = b"SKVG";
const MAX_ENTRY: usize = 8 * 1024;

pub(super) struct OpenedVault {
    pub prefix: Vec<u8>,
    pub secrets: VaultSecrets,
    pub snapshot: VaultSnapshot,
}

// This key exists only while importing a bundle. It never enters the signing store.
pub(super) struct DecodedBundle {
    pub transport: Secret32,
    pub snapshot: VaultSnapshot,
}

fn invalid<E>(_: E) -> KeyError {
    KeyError::InvalidFormat
}

fn kdf_map(salt: &[u8; 16], params: c::KdfParams) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(4).unwrap()
        .str("salt").unwrap().bytes(salt).unwrap()
        .str("m_cost").unwrap().u32(params.memory_kib).unwrap()
        .str("p_cost").unwrap().u32(params.lanes).unwrap()
        .str("t_cost").unwrap().u32(params.time).unwrap();
    e.into_writer()
}

fn append_u32(out: &mut Vec<u8>, n: usize) {
    out.extend_from_slice(&(n as u32).to_be_bytes());
}

fn append_bytes(out: &mut Vec<u8>, data: &[u8]) {
    append_u32(out, data.len());
    out.extend_from_slice(data);
}

struct Read<'a>(&'a [u8]);

impl<'a> Read<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(n).ok_or(KeyError::InvalidFormat)?;
        self.0 = rest;
        Ok(value)
    }

    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(invalid)?) as usize)
    }

    fn bytes(&mut self, max: usize) -> Result<&'a [u8]> {
        let count = self.u32()?;
        if count > max {
            return Err(KeyError::TooLarge);
        }
        self.take(count)
    }
}

fn kek_label(magic: &[u8; 4]) -> &'static [u8] {
    if magic == VAULT { b"SKV2-kek-check" } else { b"SKVX-v2-kek-check" }
}

fn new_prefix(magic: &[u8; 4], pass: &[u8], kdf: c::KdfParams) -> Result<(Vec<u8>, Secret32)> {
    if !kdf.validate() {
        return Err(KeyError::InvalidInput);
    }
    let salt = c::random::<16>()?;
    let params = kdf_map(&salt, kdf);
    let kek = c::derive(pass, &salt, kdf)?;
    let master = c::random_secret()?;
    let mut prefix = magic.to_vec();
    prefix.extend_from_slice(&[if magic == VAULT { 3 } else { 2 }, 0, 0, 0]);
    append_u32(&mut prefix, 1);
    append_bytes(&mut prefix, &params);
    let wrapped = c::encrypt(&kek, &prefix, master.as_slice())?;
    prefix.extend_from_slice(&c::mac(&kek, kek_label(magic)));
    append_bytes(&mut prefix, &wrapped);
    Ok((prefix, master))
}

struct Prefix<'a> {
    bytes: &'a [u8],
    wrapping_aad: &'a [u8],
    salt: [u8; 16],
    params: c::KdfParams,
    check: &'a [u8],
    wrapped: &'a [u8],
    records: &'a [u8],
}

fn inspect_prefix<'a>(raw: &'a [u8], magic: &[u8; 4]) -> Result<Prefix<'a>> {
    let mut r = Read(raw);
    if r.take(4)? != magic
        || r.take(4)? != [if magic == VAULT { 3 } else { 2 }, 0, 0, 0]
        || r.u32()? != 1
    {
        return Err(KeyError::InvalidFormat);
    }
    let params = r.bytes(128)?;
    let aad = &raw[..raw.len() - r.0.len()];
    let mut d = Decoder::new(params);
    if d.map().map_err(invalid)? != Some(4) || d.str().map_err(invalid)? != "salt" {
        return Err(KeyError::InvalidFormat);
    }
    let salt: [u8; 16] = d.bytes().map_err(invalid)?.try_into().map_err(invalid)?;
    if d.str().map_err(invalid)? != "m_cost" {
        return Err(KeyError::InvalidFormat);
    }
    let memory_kib = d.u32().map_err(invalid)?;
    if d.str().map_err(invalid)? != "p_cost" {
        return Err(KeyError::InvalidFormat);
    }
    let lanes = d.u32().map_err(invalid)?;
    if d.str().map_err(invalid)? != "t_cost" {
        return Err(KeyError::InvalidFormat);
    }
    let time = d.u32().map_err(invalid)?;
    if d.position() != params.len() {
        return Err(KeyError::InvalidFormat);
    }
    let kdf = c::KdfParams { memory_kib, time, lanes };
    // Exact canonical comparison and range validation bound KDF resource use before derivation.
    if !kdf.validate() || params != kdf_map(&salt, kdf) {
        return Err(KeyError::InvalidFormat);
    }
    let check = r.take(32)?;
    let wrapped = r.bytes(c::SEALED_32_LEN)?;
    if wrapped.len() != c::SEALED_32_LEN {
        return Err(KeyError::InvalidFormat);
    }
    Ok(Prefix {
        bytes: &raw[..raw.len() - r.0.len()],
        wrapping_aad: aad,
        salt, params: kdf, check, wrapped, records: r.0,
    })
}

fn unlock_prefix(prefix: &Prefix<'_>, magic: &[u8; 4], pass: &[u8]) -> Result<Secret32> {
    let kek = c::derive(pass, &prefix.salt, prefix.params)?;
    if !c::verify_mac(&kek, kek_label(magic), prefix.check) {
        return Err(KeyError::InvalidCredential);
    }
    c::secret_from(&c::decrypt(&kek, prefix.wrapping_aad, prefix.wrapped)?)
}

pub(super) fn confirm_prefix(raw: &[u8], pass: &[u8]) -> Result<Secret32> {
    let prefix = inspect_prefix(raw, VAULT)?;
    if !prefix.records.is_empty() {
        return Err(KeyError::InvalidFormat);
    }
    unlock_prefix(&prefix, VAULT, pass)
}

fn encoded_entry(entry: &SealedKeyEntry) -> Vec<u8> {
    let mut e = Encoder::new(Vec::new());
    e.map(7).unwrap()
        .str("id").unwrap().bytes(&entry.id.0).unwrap()
        .str("algo").unwrap().str(entry.algo.name()).unwrap()
        .str("meta").unwrap().map(5).unwrap()
        .str("tags").unwrap().array(0).unwrap()
        .str("alias").unwrap().str(&entry.alias).unwrap()
        .str("comment").unwrap();
    match &entry.comment {
        Some(comment) => { e.str(comment).unwrap(); }
        None => { e.null().unwrap(); }
    }
    e.str("purpose").unwrap();
    match &entry.purpose {
        Some(purpose) => { e.str(purpose).unwrap(); }
        None => { e.null().unwrap(); }
    }
    e.str("expires").unwrap();
    match entry.expires {
        Some(expires) => { e.u64(expires).unwrap(); }
        None => { e.null().unwrap(); }
    }
    e.str("pubkey").unwrap().bytes(&entry.public).unwrap()
        .str("created").unwrap().u64(entry.created).unwrap()
        .str("key_sealed").unwrap().bytes(&entry.sealed).unwrap()
        .str("dek_wrapped").unwrap().bytes(&entry.wrapped).unwrap();
    e.into_writer()
}

fn key(d: &mut Decoder<'_>, name: &str) -> Result<()> {
    if d.str().map_err(invalid)? != name { return Err(KeyError::InvalidFormat); }
    Ok(())
}

fn parse_entry(d: &mut Decoder<'_>, raw: &[u8]) -> Result<SealedKeyEntry> {
    let start = d.position();
    if d.map().map_err(invalid)? != Some(7) {
        return Err(KeyError::InvalidFormat);
    }
    key(d, "id")?;
    let id = KeyId(d.bytes().map_err(invalid)?.try_into().map_err(invalid)?);
    key(d, "algo")?;
    let algo = KeyAlgorithm::parse(d.str().map_err(invalid)?).map_err(invalid)?;
    key(d, "meta")?;
    if d.map().map_err(invalid)? != Some(5) {
        return Err(KeyError::InvalidFormat);
    }
    key(d, "tags")?;
    if d.array().map_err(invalid)? != Some(0) { return Err(KeyError::InvalidFormat); }
    key(d, "alias")?;
    let alias = d.str().map_err(invalid)?;
    key(d, "comment")?;
    let comment = if d.datatype().map_err(invalid)? == minicbor::data::Type::Null {
        d.null().map_err(invalid)?;
        None
    } else {
        Some(d.str().map_err(invalid)?)
    };
    key(d, "purpose")?;
    let purpose = if d.datatype().map_err(invalid)? == minicbor::data::Type::Null {
        d.null().map_err(invalid)?;
        None
    } else {
        Some(d.str().map_err(invalid)?)
    };
    key(d, "expires")?;
    let expires = if d.datatype().map_err(invalid)? == minicbor::data::Type::Null {
        d.null().map_err(invalid)?;
        None
    } else {
        Some(d.u64().map_err(invalid)?)
    };
    validate_metadata(alias, comment).map_err(invalid)?;
    validate_purpose(purpose).map_err(invalid)?;
    key(d, "pubkey")?;
    let public = d.bytes().map_err(invalid)?;
    key(d, "created")?;
    let created = d.u64().map_err(invalid)?;
    key(d, "key_sealed")?;
    let sealed = d.bytes().map_err(invalid)?;
    key(d, "dek_wrapped")?;
    let wrapped = d.bytes().map_err(invalid)?;
    let valid_lengths = match algo {
        KeyAlgorithm::Rsa => public.len() <= rsa::MAX_PUBLIC
            && (29..=12 + rsa::MAX_PRIVATE + 16).contains(&sealed.len()),
        _ => public.len() <= 128 && sealed.len() == c::SEALED_32_LEN,
    };
    if !valid_lengths || wrapped.len() != c::SEALED_32_LEN {
        return Err(KeyError::InvalidFormat);
    }
    let entry = SealedKeyEntry {
        id, algo, public: public.to_vec(), wrapped: wrapped.to_vec(), sealed: sealed.to_vec(),
        created, alias: alias.to_owned(), comment: comment.map(str::to_owned),
        purpose: purpose.map(str::to_owned), expires,
    };
    if raw.get(start..d.position()) != Some(encoded_entry(&entry).as_slice()) {
        return Err(KeyError::InvalidFormat);
    }
    Ok(entry)
}

fn aad(entry: &SealedKeyEntry) -> Vec<u8> {
    let mut data = entry.id.0.to_vec();
    data.extend_from_slice(&entry.public);
    data
}

pub(super) fn seal(entry: &mut SealedKeyEntry, mk: &[u8; 32], private: &PlainPrivateKey) -> Result<()> {
    let dek = c::random_secret()?;
    let bind = aad(entry);
    entry.wrapped = c::encrypt(mk, &bind, dek.as_slice())?;
    entry.sealed = match (entry.algo, private) {
        (KeyAlgorithm::Rsa, PlainPrivateKey::Rsa(key)) => c::encrypt(&dek, &bind, &rsa::encode(key)?)?,
        (KeyAlgorithm::Ed25519 | KeyAlgorithm::EcdsaP256, PlainPrivateKey::Fixed(key)) => {
            c::encrypt(&dek, &bind, key.as_slice())?
        }
        _ => return Err(KeyError::AlgorithmMismatch),
    };
    Ok(())
}

pub(super) fn open_private(entry: &SealedKeyEntry, mk: &[u8; 32]) -> Result<PlainPrivateKey> {
    let bind = aad(entry);
    let dek = c::secret_from(&c::decrypt(mk, &bind, &entry.wrapped)?)?;
    let bytes = c::decrypt(&dek, &bind, &entry.sealed)?;
    if entry.algo == KeyAlgorithm::Rsa {
        let mut fields = bytes.as_slice();
        let private = rsa::parse(&mut fields)?;
        if !fields.is_empty() {
            return Err(KeyError::InvalidFormat);
        }
        return Ok(private);
    }
    Ok(PlainPrivateKey::Fixed(c::secret_from(&bytes)?))
}

pub(super) fn rewrap(entry: &SealedKeyEntry, from: &[u8; 32], to: &[u8; 32]) -> Result<SealedKeyEntry> {
    let bind = aad(entry);
    let dek = c::secret_from(&c::decrypt(from, &bind, &entry.wrapped)?)?;
    let mut new = entry.clone();
    new.wrapped = c::encrypt(to, &bind, dek.as_slice())?;
    Ok(new)
}

fn encode_entries(entries: &[SealedKeyEntry]) -> Result<Vec<u8>> {
    if entries.len() > MAX_KEYS {
        return Err(KeyError::TooLarge);
    }
    let mut out = Vec::new();
    append_u32(&mut out, entries.len());
    for entry in entries {
        let encoded = encoded_entry(entry);
        if encoded.len() > MAX_ENTRY || out.len() + 4 + encoded.len() > MAX_FILE - 512 {
            return Err(KeyError::TooLarge);
        }
        append_bytes(&mut out, &encoded);
    }
    Ok(out)
}

fn parse_entries(bytes: &[u8]) -> Result<VaultSnapshot> {
    let mut r = Read(bytes);
    let count = r.u32()?;
    if count > MAX_KEYS {
        return Err(KeyError::TooLarge);
    }
    if count > r.0.len() / 12 { return Err(KeyError::InvalidFormat); }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let frame = r.bytes(MAX_ENTRY)?;
        let mut d = Decoder::new(frame);
        entries.push(parse_entry(&mut d, frame)?);
        if d.position() != frame.len() { return Err(KeyError::InvalidFormat); }
    }
    if !r.0.is_empty() {
        return Err(KeyError::InvalidFormat);
    }
    validate_uniqueness(&entries)?;
    Ok(VaultSnapshot { entries })
}

fn validate_key_material(snapshot: &VaultSnapshot, mk: &[u8; 32]) -> Result<()> {
    for entry in &snapshot.entries {
        let material = open_private(entry, mk)?;
        if c::public_blob(entry.algo, &material)? != entry.public {
            return Err(KeyError::InvalidFormat);
        }
        if let PlainPrivateKey::Rsa(key) = &material {
            rsa::validate_primes(key)?;
        }
    }
    Ok(())
}

fn decode_entries(bytes: &[u8], mk: &[u8; 32]) -> Result<VaultSnapshot> {
    let snapshot = parse_entries(bytes)?;
    validate_key_material(&snapshot, mk)?;
    Ok(snapshot)
}

pub(super) fn validate_uniqueness(entries: &[SealedKeyEntry]) -> Result<()> {
    let mut ids = HashSet::new();
    let mut aliases = HashSet::new();
    let mut fingerprints = HashSet::new();
    for entry in entries {
        if !ids.insert(entry.id.0)
            || !aliases.insert(entry.alias.as_str())
            || !fingerprints.insert(c::digest(&entry.public))
        {
            return Err(KeyError::Conflict);
        }
    }
    Ok(())
}

fn signed(mut body: Vec<u8>, mk: &[u8; 32], domain: &[u8]) -> Vec<u8> {
    let tag = c::mac(&c::domain_key(mk, domain), &body);
    body.extend_from_slice(&tag);
    body
}

fn split_mac(raw: &[u8]) -> Result<(&[u8], &[u8])> {
    if raw.len() > MAX_FILE { return Err(KeyError::TooLarge); }
    let data_len = raw.len().checked_sub(32).ok_or(KeyError::InvalidFormat)?;
    Ok(raw.split_at(data_len))
}

fn authenticated<'a>(raw: &'a [u8], mk: &[u8; 32], domain: &[u8]) -> Result<&'a [u8]> {
    let (data, tag) = split_mac(raw)?;
    if !c::verify_mac(&c::domain_key(mk, domain), data, tag) {
        return Err(KeyError::InvalidFormat);
    }
    Ok(data)
}

pub(super) fn initialize(pass: &[u8], kdf: c::KdfParams) -> Result<OpenedVault> {
    let (prefix, master) = new_prefix(VAULT, pass, kdf)?;
    let master = LockedMaster::new(master)?;
    Ok(OpenedVault { prefix, secrets: VaultSecrets { master }, snapshot: VaultSnapshot::default() })
}

pub(super) fn encode_vault(prefix: &[u8], mk: &[u8; 32], snapshot: &VaultSnapshot) -> Result<Vec<u8>> {
    let mut out = prefix.to_vec();
    out.extend_from_slice(&encode_entries(&snapshot.entries)?);
    Ok(signed(out, mk, b"file-mac"))
}

pub(super) fn open_vault(raw: &[u8], pass: &[u8]) -> Result<OpenedVault> {
    let (body, _) = split_mac(raw)?;
    let prefix = inspect_prefix(body, VAULT)?;
    let snapshot = parse_entries(prefix.records)?;
    let master = LockedMaster::new(unlock_prefix(&prefix, VAULT, pass)?)?;
    authenticated(raw, &master, b"file-mac")?;
    validate_key_material(&snapshot, &master)?;
    Ok(OpenedVault { prefix: prefix.bytes.to_vec(), secrets: VaultSecrets { master }, snapshot })
}

pub(super) fn open_trusted_prefix(
    raw: &[u8],
    prefix: &[u8],
    master: &[u8; 32],
) -> Result<VaultSnapshot> {
    let body = authenticated(raw, master, b"file-mac")?;
    let records = body.strip_prefix(prefix).ok_or(KeyError::InvalidFormat)?;
    decode_entries(records, master)
}

pub(super) fn encode_bundle(
    entries: &[&SealedKeyEntry],
    mk: &[u8; 32],
    pass: &[u8],
    kdf: c::KdfParams,
) -> Result<Vec<u8>> {
    let (mut prefix, transport) = new_prefix(EXPORT, pass, kdf)?;
    let records = entries.iter().map(|entry| rewrap(entry, mk, &transport)).collect::<Result<Vec<_>>>()?;
    let payload_key = c::domain_key(&transport, b"skvx-v2-payload");
    let cipher = c::encrypt(&payload_key, &prefix, &encode_entries(&records)?)?;
    append_bytes(&mut prefix, &cipher);
    if prefix.len() + 32 > MAX_FILE {
        return Err(KeyError::TooLarge);
    }
    Ok(signed(prefix, &transport, b"skvx-v2-mac"))
}

pub(super) fn decode_bundle(raw: &[u8], pass: &[u8]) -> Result<DecodedBundle> {
    let (body, _) = split_mac(raw)?;
    let prefix = inspect_prefix(body, EXPORT)?;
    let mut r = Read(prefix.records);
    let cipher = r.bytes(MAX_FILE)?;
    if cipher.len() < 32 || !r.0.is_empty() { return Err(KeyError::InvalidFormat); }
    let master = unlock_prefix(&prefix, EXPORT, pass)?;
    authenticated(raw, &master, b"skvx-v2-mac")?;
    let records = c::decrypt(&c::domain_key(&master, b"skvx-v2-payload"), prefix.bytes, cipher)?;
    let snapshot = decode_entries(&records, &master)?;
    if snapshot.entries.is_empty() { return Err(KeyError::InvalidFormat); }
    Ok(DecodedBundle { transport: master, snapshot })
}

pub(super) fn encode_guard(guard: &VaultGuard, mk: &[u8; 32]) -> Result<Vec<u8>> {
    if guard.revoked.len() > MAX_TOMBSTONES { return Err(KeyError::TooLarge); }
    let mut bytes = GUARD.to_vec();
    bytes.push(1);
    append_u32(&mut bytes, guard.revoked.len());
    for entry in &guard.revoked {
        bytes.extend_from_slice(&entry.id.0);
        bytes.extend_from_slice(&entry.fingerprint);
    }
    Ok(signed(bytes, mk, b"vault-guard-v1"))
}

pub(super) fn decode_guard(raw: &[u8], mk: &[u8; 32], snapshot: &VaultSnapshot) -> Result<VaultGuard> {
    let mut r = Read(authenticated(raw, mk, b"vault-guard-v1")?);
    if r.take(4)? != GUARD || r.take(1)? != [1] { return Err(KeyError::InvalidFormat); }
    let count = r.u32()?;
    if count > MAX_TOMBSTONES || r.0.len() != count * 48 { return Err(KeyError::InvalidFormat); }
    if count > MAX_TOMBSTONES.saturating_sub(snapshot.entries.len()) { return Err(KeyError::RecoveryRequired); }
    let mut revoked: Vec<RevocationTombstone> = Vec::with_capacity(count);
    let mut fingerprints = HashSet::new();
    for _ in 0..count {
        let id = KeyId(r.take(16)?.try_into().map_err(invalid)?);
        let fingerprint = r.take(32)?.try_into().map_err(invalid)?;
        if revoked.last().is_some_and(|prev| prev.id >= id) || !fingerprints.insert(fingerprint) {
            return Err(KeyError::InvalidFormat);
        }
        revoked.push(RevocationTombstone { id, fingerprint });
    }
    for entry in &snapshot.entries {
        if revoked.binary_search_by_key(&entry.id, |t| t.id).is_ok()
            || fingerprints.contains(&c::digest(&entry.public))
        {
            return Err(KeyError::RecoveryRequired);
        }
    }
    Ok(VaultGuard { revoked })
}
