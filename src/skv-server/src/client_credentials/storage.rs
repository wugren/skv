use super::policy::{
    AkId, AllowedKeys, ClientCredential, ClientId, CredentialError, CredentialPolicy,
    CredentialState, Environment, Result, Scopes,
};
use crate::key_management::KeyId;
use crate::notification::NotificationSetting;
use sqlx::pool::PoolConnection;
use sqlx::sqlite::SqliteRow;
use sqlx::{Connection, Row, Sqlite, SqliteConnection, SqlitePool, Transaction};
use std::collections::BTreeSet;

const APPLICATION_ID: i64 = 0x534b_5643; // SKVC
const SCHEMA_VERSION: i64 = 2;
const SELECT: &str = "SELECT ak_id, client_id, environment, label, issued_by, issued_at,
    expires_at, rotated_at, revoked_at, state, scopes, all_keys, key_ids, allowed_cidrs,
    device_id, rate_limit, notify_on_sign, notify_channels, secret_digest, auth_revision
    FROM skv_client_credentials";
const EXPECTED_COLUMNS: [&str; 20] = [
    "ak_id", "client_id", "environment", "label", "issued_by", "issued_at", "expires_at",
    "rotated_at", "revoked_at", "state", "scopes", "all_keys", "key_ids", "allowed_cidrs",
    "device_id", "rate_limit", "notify_on_sign", "notify_channels", "secret_digest",
    "auth_revision",
];

pub(super) struct Record {
    pub(super) info: ClientCredential,
    pub(super) digest: Option<[u8; 32]>,
    pub(super) revision: i64,
}

pub(super) struct WriteConnection {
    db: PoolConnection<Sqlite>,
    reusable: bool,
}

impl WriteConnection {
    pub(super) async fn begin(&mut self) -> Result<Transaction<'_, Sqlite>> {
        self.reusable = false;
        Ok(self.db.begin_with("BEGIN IMMEDIATE").await?)
    }

    pub(super) fn settled(&mut self) {
        self.reusable = true;
    }
}

impl Drop for WriteConnection {
    fn drop(&mut self) {
        if !self.reusable {
            // SQLite can roll a transaction back itself while SQLx still tracks
            // it as open. Do not let an ambiguous/cancelled transaction poison the pool.
            self.db.close_on_drop();
        }
    }
}

pub(super) async fn write_connection(pool: &SqlitePool) -> Result<WriteConnection> {
    Ok(WriteConnection { db: pool.acquire().await?, reusable: true })
}

async fn markers(db: &mut SqliteConnection) -> Result<(i64, i64)> {
    let app = sqlx::query_scalar("PRAGMA application_id").fetch_one(&mut *db).await?;
    let version = sqlx::query_scalar("PRAGMA user_version").fetch_one(&mut *db).await?;
    Ok((app, version))
}

async fn verify_columns(db: &mut SqliteConnection) -> Result<()> {
    let rows = sqlx::query("PRAGMA table_info(skv_client_credentials)")
        .fetch_all(&mut *db)
        .await?;
    let mut columns = Vec::with_capacity(rows.len());
    for row in rows {
        columns.push(row.try_get::<String, _>("name")?);
    }
    if columns.iter().map(String::as_str).eq(EXPECTED_COLUMNS.iter().copied()) {
        Ok(())
    } else {
        Err(CredentialError::UnsupportedSchema)
    }
}

pub(super) async fn require_schema(db: &mut SqliteConnection) -> Result<()> {
    if markers(&mut *db).await? != (APPLICATION_ID, SCHEMA_VERSION) {
        return Err(CredentialError::UnsupportedSchema);
    }
    verify_columns(db).await
}

pub(super) async fn initialize(pool: &SqlitePool) -> Result<()> {
    let mut connection = write_connection(pool).await?;
    let mut tx = connection.begin().await?;
    match markers(&mut tx).await? {
        (APPLICATION_ID, SCHEMA_VERSION) => verify_columns(&mut tx).await?,
        (0, 0) => {
            let occupied: i64 = sqlx::query_scalar("SELECT count(*) FROM sqlite_schema")
                .fetch_one(&mut *tx).await?;
            if occupied != 0 {
                return Err(CredentialError::UnsupportedSchema);
            }
            sqlx::query(
                "CREATE TABLE skv_client_credentials (
                   ak_id BLOB NOT NULL PRIMARY KEY CHECK(length(ak_id) = 16),
                   client_id BLOB NOT NULL CHECK(length(client_id) = 16),
                   environment TEXT NOT NULL
                       CHECK(environment IN ('production', 'staging', 'development')),
                   label TEXT NOT NULL,
                   issued_by TEXT NOT NULL,
                   issued_at INTEGER NOT NULL CHECK(issued_at >= 0),
                   expires_at INTEGER CHECK(expires_at > issued_at),
                   rotated_at INTEGER CHECK(rotated_at >= issued_at),
                   revoked_at INTEGER CHECK(revoked_at >= issued_at),
                   state INTEGER NOT NULL CHECK(state BETWEEN 0 AND 2),
                   scopes INTEGER NOT NULL CHECK(scopes BETWEEN 0 AND 31),
                   all_keys INTEGER NOT NULL CHECK(all_keys IN (0, 1)),
                   key_ids BLOB NOT NULL CHECK(length(key_ids) % 16 = 0 AND
                       (all_keys = 0 OR length(key_ids) = 0)),
                   allowed_cidrs TEXT NOT NULL,
                   device_id TEXT,
                   rate_limit INTEGER CHECK(rate_limit BETWEEN 1 AND 4294967295),
                   notify_on_sign INTEGER NOT NULL CHECK(notify_on_sign IN (0, 1)),
                   notify_channels TEXT NOT NULL,
                   secret_digest BLOB,
                   auth_revision INTEGER NOT NULL CHECK(auth_revision >= 1),
                   CHECK((state = 2 AND revoked_at IS NOT NULL AND secret_digest IS NULL) OR
                         (state <> 2 AND revoked_at IS NULL AND secret_digest IS NOT NULL AND
                          length(secret_digest) = 32))
                 ) STRICT",
            ).execute(&mut *tx).await?;
            sqlx::query("PRAGMA application_id = 1397446211").execute(&mut *tx).await?;
            sqlx::query("PRAGMA user_version = 2").execute(&mut *tx).await?;
        }
        _ => return Err(CredentialError::UnsupportedSchema),
    }
    let integrity: String = sqlx::query_scalar("PRAGMA quick_check(1)")
        .fetch_one(&mut *tx).await?;
    if integrity != "ok" {
        return Err(CredentialError::InvalidRecord);
    }
    // Validate that the versioned table can actually be read.
    sqlx::query(&format!("{SELECT} LIMIT 0")).fetch_all(&mut *tx).await?;
    tx.commit().await?;
    connection.settled();
    Ok(())
}

fn bytes<const N: usize>(value: Vec<u8>) -> Result<[u8; N]> {
    value.try_into().map_err(|_| CredentialError::InvalidRecord)
}

fn decode(row: SqliteRow) -> Result<Record> {
    use CredentialError::InvalidRecord;

    let state = match row.try_get::<i64, _>("state")? {
        0 => CredentialState::Active,
        1 => CredentialState::Disabled,
        2 => CredentialState::Revoked,
        _ => return Err(InvalidRecord),
    };
    let identifiers: Vec<u8> = row.try_get("key_ids")?;
    let allowed_keys = match row.try_get::<i64, _>("all_keys")? {
        0 if identifiers.len() % 16 == 0 => {
            let keys = identifiers.chunks_exact(16)
                .map(|chunk| KeyId(chunk.try_into().expect("16-byte chunk")))
                .collect::<BTreeSet<_>>();
            if keys.len() != identifiers.len() / 16 {
                return Err(InvalidRecord);
            }
            AllowedKeys::Only(keys)
        }
        1 if identifiers.is_empty() => AllowedKeys::All,
        _ => return Err(InvalidRecord),
    };
    let raw_cidrs: String = row.try_get("allowed_cidrs")?;
    let allowed_cidrs = if raw_cidrs.is_empty() {
        Vec::new()
    } else {
        raw_cidrs.split(',').map(str::parse).collect::<Result<_>>()
            .map_err(|_| InvalidRecord)?
    };
    let rate_limit = row.try_get::<Option<i64>, _>("rate_limit")?
        .map(u32::try_from).transpose().map_err(|_| InvalidRecord)?;
    let notify_enabled = match row.try_get::<i64, _>("notify_on_sign")? {
        0 => false,
        1 => true,
        _ => return Err(InvalidRecord),
    };
    let notify_channels: String = row.try_get("notify_channels")?;
    let policy = CredentialPolicy {
        scopes: Scopes::from_bits(row.try_get("scopes")?)?,
        allowed_keys,
        allowed_cidrs,
        device_id: row.try_get("device_id")?,
        rate_limit,
        notify: NotificationSetting {
            enabled: notify_enabled,
            channels: NotificationSetting::parse_channels_json(&notify_channels)
                .map_err(|_| InvalidRecord)?,
        },
    };
    policy.validate().map_err(|_| InvalidRecord)?;
    let environment = Environment::parse(row.try_get("environment")?)
        .map_err(|_| InvalidRecord)?;
    let info = ClientCredential {
        ak_id: AkId(bytes(row.try_get("ak_id")?)?),
        client_id: ClientId(bytes(row.try_get("client_id")?)?),
        environment,
        label: row.try_get("label")?,
        issued_by: row.try_get("issued_by")?,
        issued_at: row.try_get("issued_at")?,
        expires_at: row.try_get("expires_at")?,
        rotated_at: row.try_get("rotated_at")?,
        revoked_at: row.try_get("revoked_at")?,
        state,
        policy,
    };
    let digest = row.try_get::<Option<Vec<u8>>, _>("secret_digest")?
        .map(bytes).transpose()?;
    let revision = row.try_get::<i64, _>("auth_revision")?;
    let revoked = state == CredentialState::Revoked;
    if revision < 1 || info.issued_at < 0 || info.label.trim().is_empty()
        || info.issued_by.trim().is_empty()
        || info.expires_at.is_some_and(|value| value <= info.issued_at)
        || info.rotated_at.is_some_and(|value| value < info.issued_at)
        || info.revoked_at.is_some_and(|value| value < info.issued_at)
        || (revoked != digest.is_none()) || (revoked != info.revoked_at.is_some())
    {
        return Err(InvalidRecord);
    }
    Ok(Record { info, digest, revision })
}

pub(super) async fn get(db: &mut SqliteConnection, id: AkId) -> Result<Option<Record>> {
    sqlx::query(&format!("{SELECT} WHERE ak_id = ?")).bind(id.0.as_slice())
        .fetch_optional(db).await?.map(decode).transpose()
}

pub(super) async fn all(db: &mut SqliteConnection) -> Result<Vec<Record>> {
    sqlx::query(&format!("{SELECT} ORDER BY ak_id"))
        .fetch_all(db).await?.into_iter().map(decode).collect()
}

fn state(value: CredentialState) -> i64 {
    match value {
        CredentialState::Active => 0,
        CredentialState::Disabled => 1,
        CredentialState::Revoked => 2,
    }
}

fn encode_policy(value: &CredentialPolicy) -> (i64, Vec<u8>, String, i64, String) {
    let cidrs = value.allowed_cidrs.iter().map(ToString::to_string).collect::<Vec<_>>().join(",");
    let notify_enabled = i64::from(value.notify.enabled);
    let notify_channels = NotificationSetting::channels_json(&value.notify.channels);
    let (all_keys, key_ids) = match &value.allowed_keys {
        AllowedKeys::Only(keys) => (0, keys.iter().flat_map(|key| key.0).collect()),
        AllowedKeys::All => (1, Vec::new()),
    };
    (all_keys, key_ids, cidrs, notify_enabled, notify_channels)
}

pub(super) async fn insert(db: &mut SqliteConnection, row: &Record) -> Result<bool> {
    let info = &row.info;
    let (all_keys, key_ids, cidrs, notify_on_sign, notify_channels) =
        encode_policy(&info.policy);
    let changed = sqlx::query(
        "INSERT INTO skv_client_credentials (ak_id, client_id, environment, label, issued_by,
           issued_at, expires_at, rotated_at, revoked_at, state, scopes, all_keys, key_ids,
           allowed_cidrs, device_id, rate_limit, notify_on_sign, notify_channels,
           secret_digest, auth_revision)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(ak_id) DO NOTHING",
    )
    .bind(info.ak_id.0.as_slice()).bind(info.client_id.0.as_slice())
    .bind(info.environment.name()).bind(&info.label)
    .bind(&info.issued_by).bind(info.issued_at).bind(info.expires_at)
    .bind(info.rotated_at).bind(info.revoked_at).bind(state(info.state))
    .bind(info.policy.scopes.bits()).bind(all_keys).bind(key_ids).bind(cidrs)
    .bind(info.policy.device_id.as_deref()).bind(info.policy.rate_limit.map(i64::from))
    .bind(notify_on_sign).bind(notify_channels)
    .bind(row.digest.as_ref().map(<[u8; 32]>::as_slice)).bind(row.revision)
    .execute(db).await?.rows_affected();
    Ok(changed == 1)
}

pub(super) async fn replace(
    db: &mut SqliteConnection, row: &Record, previous: i64,
) -> Result<()> {
    let info = &row.info;
    let (all_keys, key_ids, cidrs, notify_on_sign, notify_channels) =
        encode_policy(&info.policy);
    let changed = sqlx::query(
        "UPDATE skv_client_credentials SET environment = ?, label = ?, expires_at = ?,
           rotated_at = ?, revoked_at = ?, state = ?, scopes = ?, all_keys = ?, key_ids = ?,
           allowed_cidrs = ?, device_id = ?, rate_limit = ?, notify_on_sign = ?,
           notify_channels = ?, secret_digest = ?, auth_revision = ?
         WHERE ak_id = ? AND auth_revision = ?",
    )
    .bind(info.environment.name()).bind(&info.label)
    .bind(info.expires_at).bind(info.rotated_at).bind(info.revoked_at).bind(state(info.state))
    .bind(info.policy.scopes.bits()).bind(all_keys).bind(key_ids).bind(cidrs)
    .bind(info.policy.device_id.as_deref()).bind(info.policy.rate_limit.map(i64::from))
    .bind(notify_on_sign).bind(notify_channels)
    .bind(row.digest.as_ref().map(<[u8; 32]>::as_slice)).bind(row.revision)
    .bind(info.ak_id.0.as_slice()).bind(previous)
    .execute(db).await?.rows_affected();
    if changed == 1 { Ok(()) } else { Err(CredentialError::InvalidRecord) }
}

pub(super) async fn delete(db: &mut SqliteConnection, id: AkId) -> Result<()> {
    let changed = sqlx::query("DELETE FROM skv_client_credentials WHERE ak_id = ?")
        .bind(id.0.as_slice())
        .execute(db)
        .await?
        .rows_affected();
    if changed == 1 { Ok(()) } else { Err(CredentialError::InvalidRecord) }
}
