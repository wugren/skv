use sqlx::{QueryBuilder, Row, Sqlite, SqliteConnection, SqlitePool, sqlite::SqliteRow};
use std::{collections::HashMap, fmt::Write as _, net::IpAddr, num::NonZeroU32};
use tokio::io::{AsyncWrite, AsyncWriteExt};

const COLUMNS: &str =
    "log_id,occurred_at_ms,event_kind,outcome,client_id,key_id,duration_ms,reason_code,signing_mode";
const TABLE: &str = "skv_diagnostic_log_v1";
pub(crate) const DEFAULT_LIMIT: u32 = 100;
const MAX_LIMIT: u32 = 500;
pub(crate) const DAY_MS: i64 = 86_400_000;
pub(crate) const BUCKET_MS: i64 = 300_000;
const MAX_BUCKETS: i64 = 1_000;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum LogError {
    InvalidInput,
    Storage,
    Output,
}

impl From<sqlx::Error> for LogError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

type Result<T> = std::result::Result<T, LogError>;

// Only fixed identifiers from trusted resolver paths belong in these fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ClientId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct KeyId(pub [u8; 16]);

macro_rules! codes {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub(crate) enum $name { $($variant),+ }

        impl $name {
            pub(crate) fn code(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }

            pub(crate) fn parse(code: &str) -> Result<Self> {
                match code { $($value => Ok(Self::$variant),)+ _ => Err(LogError::Storage) }
            }
        }
    };
}

codes!(EventKind { SignRequest => "sign_request", Runtime => "runtime" });
codes!(Outcome { Success => "success", Denied => "denied", Error => "error" });
codes!(SigningMode { Bound => "bound", Unbound => "unbound" });
codes!(ReasonCode {
    AccessDenied => "access_denied",
    VaultLocked => "vault_locked",
    VaultUninitialized => "vault_uninitialized",
    ServiceFailure => "service_failure",
});

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LogEntry {
    pub occurred_at_ms: i64,
    pub event_kind: EventKind,
    pub outcome: Outcome,
    pub client_id: Option<ClientId>,
    // Set only from trusted transport metadata for a signing request.
    pub source_ip: Option<IpAddr>,
    pub key_id: Option<KeyId>,
    pub duration_ms: Option<i64>,
    pub reason_code: Option<ReasonCode>,
    pub signing_mode: Option<SigningMode>,
}

pub(crate) fn id_hex(bytes: [u8; 16]) -> String {
    let mut hex = String::with_capacity(32);
    for byte in bytes {
        // Writing into a String is infallible.
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

impl LogEntry {
    fn validate(self) -> Result<()> {
        let signing_mode_valid = match self.event_kind {
            // Key-listing failures use SignRequest without a bound/unbound mode.
            EventKind::SignRequest => true,
            EventKind::Runtime => self.signing_mode.is_none(),
        };
        if self.occurred_at_ms < 0
            || self.duration_ms.is_some_and(|ms| ms < 0)
            || (self.outcome == Outcome::Success) != self.reason_code.is_none()
            || (self.source_ip.is_some() && self.event_kind != EventKind::SignRequest)
            || !signing_mode_valid
        {
            return Err(LogError::InvalidInput);
        }
        Ok(())
    }
    fn decode(row: &SqliteRow) -> Result<(i64, Self)> {
        fn fixed_id(bytes: Option<Vec<u8>>) -> Result<Option<[u8; 16]>> {
            bytes.map(|bytes| bytes.try_into().map_err(|_| LogError::Storage)).transpose()
        }

        let reason: Option<&str> = row.try_get("reason_code")?;
        let signing_mode: Option<&str> = row.try_get("signing_mode")?;
        let source_ip: Option<&str> = row.try_get("source_ip")?;
        let entry = Self {
            occurred_at_ms: row.try_get("occurred_at_ms")?,
            event_kind: EventKind::parse(row.try_get("event_kind")?)?,
            outcome: Outcome::parse(row.try_get("outcome")?)?,
            client_id: fixed_id(row.try_get("client_id")?)?.map(ClientId),
            source_ip: source_ip.map(|ip| ip.parse().map_err(|_| LogError::Storage)).transpose()?,
            key_id: fixed_id(row.try_get("key_id")?)?.map(KeyId),
            duration_ms: row.try_get("duration_ms")?,
            reason_code: reason.map(ReasonCode::parse).transpose()?,
            signing_mode: signing_mode.map(SigningMode::parse).transpose()?,
        };
        entry.validate().map_err(|_| LogError::Storage)?;
        let log_id = row.try_get("log_id")?;
        if log_id <= 0 {
            return Err(LogError::Storage);
        }
        Ok((log_id, entry))
    }

    fn csv(self, log_id: i64) -> String {
        format!(
            "{},{},{},{},{},{},{},{},{}\n",
            log_id,
            self.occurred_at_ms,
            self.event_kind.code(),
            self.outcome.code(),
            self.client_id.map(|id| id_hex(id.0)).unwrap_or_default(),
            self.key_id.map(|id| id_hex(id.0)).unwrap_or_default(),
            self.duration_ms.map(|ms| ms.to_string()).unwrap_or_default(),
            self.reason_code.map(ReasonCode::code).unwrap_or_default(),
            self.signing_mode.map(SigningMode::code).unwrap_or_default(),
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LogFilter {
    pub from_ms: i64,
    pub to_ms: i64,
    pub outcome: Option<Outcome>,
    pub client_id: Option<ClientId>,
    pub key_id: Option<KeyId>,
}

fn validate_range(from_ms: i64, to_ms: i64) -> Result<()> {
    if from_ms < 0 || to_ms <= from_ms {
        return Err(LogError::InvalidInput);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LogCursor {
    filter: LogFilter,
    pub(crate) occurred_at_ms: i64,
    pub(crate) log_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct LogQuery {
    pub filter: LogFilter,
    pub limit: Option<u32>,
    pub cursor: Option<LogCursor>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct LogPage {
    pub entries: Vec<LogEntry>,
    pub next_cursor: Option<LogCursor>,
}

pub(crate) type PageRows = (Vec<(i64, LogEntry)>, Option<LogCursor>);

pub(crate) struct SignQuery {
    pub filter: LogFilter,
    pub source_ip: Option<IpAddr>,
    pub reason_code: Option<ReasonCode>,
    pub limit: u32,
    pub before: Option<(i64, i64)>,
}

impl SignQuery {
    pub(crate) fn validate(&self) -> Result<()> {
        let range = self.filter.from_ms..self.filter.to_ms;
        validate_range(range.start, range.end)?;
        if !(1..=MAX_LIMIT).contains(&self.limit)
            || self.before.is_some_and(|(ms, id)| !range.contains(&ms) || id <= 0)
        {
            return Err(LogError::InvalidInput);
        }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct LogSummary {
    pub requests: i64,
    pub denied: i64,
    pub requests_per_second: f64,
    pub latency_samples: i64,
    pub mean_duration_ms: Option<f64>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct OutcomeCounts {
    pub success: i64,
    pub denied: i64,
    pub error: i64,
}

impl OutcomeCounts {
    pub(crate) fn total(self) -> i64 {
        self.success.saturating_add(self.denied).saturating_add(self.error)
    }
}

pub(crate) fn utc_day_window(now_ms: i64) -> (i64, i64) {
    let start = now_ms - now_ms.rem_euclid(DAY_MS);
    (start, start + DAY_MS)
}

/// Last 20 complete five-minute buckets, ending at the boundary before now.
pub(crate) fn bucket_window(now_ms: i64) -> (i64, i64) {
    let end = now_ms - now_ms.rem_euclid(BUCKET_MS);
    (end - 20 * BUCKET_MS, end)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CredentialUsage {
    pub signatures: i64,
    pub denied: i64,
    pub last_used_at_ms: Option<i64>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Retention(NonZeroU32);

impl Retention {
    pub(crate) fn from_days(days: u32) -> Result<Self> {
        NonZeroU32::new(days).map(Self).ok_or(LogError::InvalidInput)
    }
}

impl Default for Retention {
    fn default() -> Self {
        Self(NonZeroU32::new(30).unwrap())
    }
}

pub(crate) async fn initialize_schema(pool: &SqlitePool) -> Result<()> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS skv_diagnostic_log_v1 (
            log_id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at_ms INTEGER NOT NULL CHECK (occurred_at_ms >= 0),
            event_kind TEXT NOT NULL CHECK (event_kind IN ('sign_request', 'runtime')),
            outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
            client_id BLOB CHECK (client_id IS NULL OR length(client_id) = 16),
            key_id BLOB CHECK (key_id IS NULL OR length(key_id) = 16),
            duration_ms INTEGER CHECK (duration_ms IS NULL OR duration_ms >= 0),
            reason_code TEXT CHECK (reason_code IN ('access_denied', 'vault_locked', 'vault_uninitialized', 'service_failure')),
            source_ip TEXT CHECK (source_ip IS NULL OR event_kind = 'sign_request'),
            signing_mode TEXT CHECK (signing_mode IS NULL OR signing_mode IN ('bound', 'unbound')),
            CHECK ((outcome = 'success' AND reason_code IS NULL)
                OR (outcome <> 'success' AND reason_code IS NOT NULL)),
            CHECK (event_kind = 'sign_request' OR signing_mode IS NULL)
        ) STRICT",
    )
    .execute(&mut *tx)
    .await?;
    let schema_sql: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'skv_diagnostic_log_v1'",
    )
    .fetch_one(&mut *tx)
    .await?;
    let compatible = [
        "'access_denied', 'vault_locked', 'vault_uninitialized', 'service_failure'",
        "event_kind = 'sign_request' OR signing_mode IS NULL",
    ]
    .iter()
    .all(|marker| schema_sql.contains(marker));
    if !compatible {
        // Old diagnostic tables are incompatible and are not migrated or rewritten.
        return Err(LogError::Storage);
    }
    sqlx::query("CREATE INDEX IF NOT EXISTS skv_diagnostic_log_v1_order ON skv_diagnostic_log_v1 (occurred_at_ms DESC, log_id DESC)")
        .execute(&mut *tx)
        .await?;
    sqlx::query(&format!("SELECT {COLUMNS},source_ip FROM {TABLE} LIMIT 0"))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

pub(crate) struct LogStore {
    pool: SqlitePool,
}

impl LogStore {
    pub(crate) fn new(pool: SqlitePool) -> Self {
        Self { pool }
    }

    pub(crate) async fn add_log(&self, entry: LogEntry) -> Result<()> {
        entry.validate()?;
        sqlx::query(
            "INSERT INTO skv_diagnostic_log_v1
             (occurred_at_ms, event_kind, outcome, client_id, key_id, duration_ms, reason_code, source_ip, signing_mode)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(entry.occurred_at_ms)
        .bind(entry.event_kind.code())
        .bind(entry.outcome.code())
        .bind(entry.client_id.map(|id| id.0.to_vec()))
        .bind(entry.key_id.map(|id| id.0.to_vec()))
        .bind(entry.duration_ms)
        .bind(entry.reason_code.map(ReasonCode::code))
        .bind(entry.source_ip.map(|ip| ip.to_string()))
        .bind(entry.signing_mode.map(SigningMode::code))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    pub(crate) async fn query_logs(&self, query: LogQuery) -> Result<LogPage> {
        let filter = query.filter;
        validate_range(filter.from_ms, filter.to_ms)?;
        let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
        if limit == 0 || limit > MAX_LIMIT || query.cursor.is_some_and(|cursor| cursor.filter != filter) {
            return Err(LogError::InvalidInput);
        }
        let mut conn = self.pool.acquire().await?;
        let (rows, next_cursor) = read_page(&mut conn, filter, query.cursor, limit, None).await?;
        let entries = rows.into_iter().map(|(_, entry)| entry).collect();
        Ok(LogPage { entries, next_cursor })
    }

    pub(crate) async fn query_sign_logs(&self, query: SignQuery) -> Result<PageRows> {
        query.validate()?;
        let filter = query.filter;
        let cursor = query.before.map(|(occurred_at_ms, log_id)| LogCursor {
            filter, occurred_at_ms, log_id,
        });
        let mut conn = self.pool.acquire().await?;
        read_page(&mut conn, filter, cursor, query.limit, Some(&query)).await
    }

    pub(crate) async fn sign_log(&self, log_id: i64) -> Result<Option<LogEntry>> {
        let row = sqlx::query(&format!(
            "SELECT {COLUMNS},source_ip FROM {TABLE} WHERE log_id = ? AND event_kind = 'sign_request'"
        ))
        .bind(log_id)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref().map(LogEntry::decode).transpose().map(|row| row.map(|(_, entry)| entry))
    }

    pub(crate) async fn export_csv<W: AsyncWrite + Unpin>(&self, filter: LogFilter, writer: &mut W) -> Result<()> {
        validate_range(filter.from_ms, filter.to_ms)?;
        let mut tx = self.pool.begin().await?;
        writer.write_all(format!("{COLUMNS}\n").as_bytes())
            .await.map_err(|_| LogError::Output)?;
        let mut cursor = None;
        loop {
            let (rows, next_cursor) = read_page(&mut tx, filter, cursor, MAX_LIMIT, None).await?;
            for (log_id, entry) in rows {
                writer.write_all(entry.csv(log_id).as_bytes()).await.map_err(|_| LogError::Output)?;
            }
            cursor = next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        tx.commit().await?;
        writer.flush().await.map_err(|_| LogError::Output)?;
        Ok(())
    }

    pub(crate) async fn summarize(&self, from_ms: i64, to_ms: i64) -> Result<LogSummary> {
        validate_range(from_ms, to_ms)?;
        let (requests, denied, latency_samples, mean_duration_ms): (i64, i64, i64, Option<f64>) =
            sqlx::query_as(
                "SELECT COUNT(*), COUNT(CASE WHEN outcome = 'denied' THEN 1 END),
                        COUNT(duration_ms), AVG(duration_ms)
                 FROM skv_diagnostic_log_v1
                 WHERE event_kind = 'sign_request' AND occurred_at_ms >= ? AND occurred_at_ms < ?",
            )
            .bind(from_ms)
            .bind(to_ms)
            .fetch_one(&self.pool)
            .await?;
        Ok(LogSummary {
            requests,
            denied,
            requests_per_second: requests as f64 / ((to_ms - from_ms) as f64 / 1_000.0),
            latency_samples,
            mean_duration_ms,
        })
    }

    pub(crate) async fn outcome_counts(&self, from_ms: i64, to_ms: i64) -> Result<OutcomeCounts> {
        validate_range(from_ms, to_ms)?;
        let (success, denied, error): (i64, i64, i64) = sqlx::query_as(
            "SELECT COUNT(CASE WHEN outcome = 'success' THEN 1 END),
                    COUNT(CASE WHEN outcome = 'denied' THEN 1 END),
                    COUNT(CASE WHEN outcome = 'error' THEN 1 END)
             FROM skv_diagnostic_log_v1
             WHERE event_kind = 'sign_request' AND occurred_at_ms >= ? AND occurred_at_ms < ?",
        )
        .bind(from_ms)
        .bind(to_ms)
        .fetch_one(&self.pool)
        .await?;
        Ok(OutcomeCounts { success, denied, error })
    }

    pub(crate) async fn p99_duration_ms(&self, from_ms: i64, to_ms: i64) -> Result<Option<i64>> {
        validate_range(from_ms, to_ms)?;
        // Read count and rank in one snapshot. ceil(0.99*n) = n - floor(n/100).
        let value: Option<i64> = sqlx::query_scalar(
            "WITH samples AS (
                SELECT duration_ms FROM skv_diagnostic_log_v1
                WHERE event_kind = 'sign_request' AND occurred_at_ms >= ? AND occurred_at_ms < ?
                  AND duration_ms IS NOT NULL
             )
             SELECT duration_ms FROM samples ORDER BY duration_ms ASC LIMIT 1
             OFFSET (SELECT MAX(0, COUNT(*) - COUNT(*) / 100 - 1) FROM samples)",
        )
        .bind(from_ms)
        .bind(to_ms)
        .fetch_optional(&self.pool)
        .await?;
        Ok(value)
    }

    pub(crate) async fn bucket_outcome_counts(
        &self,
        from_ms: i64,
        to_ms: i64,
        bucket_ms: i64,
    ) -> Result<Vec<OutcomeCounts>> {
        validate_range(from_ms, to_ms)?;
        if bucket_ms <= 0 || (to_ms - from_ms) % bucket_ms != 0 {
            return Err(LogError::InvalidInput);
        }
        let buckets = (to_ms - from_ms) / bucket_ms;
        if !(1..=MAX_BUCKETS).contains(&buckets) {
            return Err(LogError::InvalidInput);
        }
        let rows: Vec<(i64, i64, i64, i64)> = sqlx::query_as(
            "SELECT (occurred_at_ms - ?) / ? AS bucket,
                    COUNT(CASE WHEN outcome = 'success' THEN 1 END),
                    COUNT(CASE WHEN outcome = 'denied' THEN 1 END),
                    COUNT(CASE WHEN outcome = 'error' THEN 1 END)
             FROM skv_diagnostic_log_v1
             WHERE event_kind = 'sign_request' AND occurred_at_ms >= ? AND occurred_at_ms < ?
             GROUP BY bucket",
        )
        .bind(from_ms)
        .bind(bucket_ms)
        .bind(from_ms)
        .bind(to_ms)
        .fetch_all(&self.pool)
        .await?;
        let mut counts = vec![OutcomeCounts::default(); buckets as usize];
        for (bucket, success, denied, error) in rows {
            let index = usize::try_from(bucket)
                .ok()
                .filter(|index| *index < counts.len())
                .ok_or(LogError::Storage)?;
            counts[index] = OutcomeCounts { success, denied, error };
        }
        Ok(counts)
    }

    pub(crate) async fn sign_counts_by_key(
        &self,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<HashMap<[u8; 16], i64>> {
        validate_range(from_ms, to_ms)?;
        let rows: Vec<(Vec<u8>, i64)> = sqlx::query_as(
            "SELECT key_id, COUNT(*) FROM skv_diagnostic_log_v1
             WHERE event_kind = 'sign_request' AND outcome = 'success'
               AND key_id IS NOT NULL AND occurred_at_ms >= ? AND occurred_at_ms < ?
             GROUP BY key_id",
        )
        .bind(from_ms)
        .bind(to_ms)
        .fetch_all(&self.pool)
        .await?;
        let mut counts = HashMap::with_capacity(rows.len());
        for (id, count) in rows {
            let id = id.try_into().map_err(|_| LogError::Storage)?;
            counts.insert(id, count);
        }
        Ok(counts)
    }

    pub(crate) async fn credential_usage(
        &self,
    ) -> Result<HashMap<[u8; 16], CredentialUsage>> {
        let rows: Vec<(Vec<u8>, i64, i64, i64)> = sqlx::query_as(
            "SELECT client_id,
                    COUNT(CASE WHEN outcome = 'success' THEN 1 END),
                    COUNT(CASE WHEN outcome = 'denied' THEN 1 END),
                    MAX(occurred_at_ms)
             FROM skv_diagnostic_log_v1
             WHERE event_kind = 'sign_request' AND client_id IS NOT NULL
             GROUP BY client_id",
        )
        .fetch_all(&self.pool)
        .await?;
        let mut usage = HashMap::with_capacity(rows.len());
        for (id, signatures, denied, last_used_at_ms) in rows {
            let id = id.try_into().map_err(|_| LogError::Storage)?;
            usage.insert(id, CredentialUsage {
                signatures,
                denied,
                last_used_at_ms: Some(last_used_at_ms),
            });
        }
        Ok(usage)
    }

    pub(crate) async fn purge_expired(&self, retention: Retention, now_ms: i64) -> Result<u64> {
        if now_ms < 0 {
            return Err(LogError::InvalidInput);
        }
        let cutoff = now_ms - i64::from(retention.0.get()) * DAY_MS;
        let result = sqlx::query("DELETE FROM skv_diagnostic_log_v1 WHERE occurred_at_ms < ?")
            .bind(cutoff)
            .execute(&self.pool)
            .await?;
        Ok(result.rows_affected())
    }
}

async fn read_page(
    conn: &mut SqliteConnection,
    filter: LogFilter,
    cursor: Option<LogCursor>,
    limit: u32,
    sign: Option<&SignQuery>,
) -> Result<PageRows> {
    let mut sql = QueryBuilder::<Sqlite>::new(format!("SELECT {COLUMNS},source_ip FROM {TABLE} WHERE occurred_at_ms >= "));
    sql.push_bind(filter.from_ms).push(" AND occurred_at_ms < ").push_bind(filter.to_ms);
    if let Some(sign) = sign {
        sql.push(" AND event_kind = 'sign_request'");
        if let Some(ip) = sign.source_ip {
            sql.push(" AND source_ip = ").push_bind(ip.to_string());
        }
        if let Some(reason) = sign.reason_code {
            sql.push(" AND reason_code = ").push_bind(reason.code());
        }
    }
    if let Some(outcome) = filter.outcome {
        sql.push(" AND outcome = ").push_bind(outcome.code());
    }
    if let Some(id) = filter.client_id {
        sql.push(" AND client_id = ").push_bind(id.0.to_vec());
    }
    if let Some(id) = filter.key_id {
        sql.push(" AND key_id = ").push_bind(id.0.to_vec());
    }
    if let Some(cursor) = cursor {
        sql.push(" AND (occurred_at_ms, log_id) < (").push_bind(cursor.occurred_at_ms)
            .push(", ").push_bind(cursor.log_id).push(")");
    }
    sql.push(" ORDER BY occurred_at_ms DESC, log_id DESC LIMIT ").push_bind(i64::from(limit + 1));
    let rows = sql.build().fetch_all(conn).await?;
    let entries = rows.iter().take(limit as usize).map(LogEntry::decode).collect::<Result<Vec<_>>>()?;
    let next_cursor = if rows.len() > limit as usize {
        entries.last().map(|&(log_id, entry)| LogCursor { filter, occurred_at_ms: entry.occurred_at_ms, log_id })
    } else {
        None
    };
    Ok((entries, next_cursor))
}
