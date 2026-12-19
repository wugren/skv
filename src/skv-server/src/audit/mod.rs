//! Ordered SQLite audit records for trusted service callers.

mod event;
#[cfg(test)]
mod tests;

use std::time::{SystemTime, UNIX_EPOCH};

use sqlx::{QueryBuilder, Row, SqlitePool, sqlite::SqliteRow};

pub(crate) use self::event::{AuditAction, AuditActor, AuditEntry, AuditEvent, AuditObject};

const CREATE_TABLE: &str = "CREATE TABLE skv_audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT CHECK (seq > 0),
    recorded_at_ms INTEGER NOT NULL CHECK (recorded_at_ms >= 0),
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    object TEXT,
    source TEXT
) STRICT";
const SELECT: &str =
    "SELECT seq, recorded_at_ms, actor, action, object, source FROM main.skv_audit_events";
const MAX_LIMIT: u16 = 200;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum AuditError {
    InvalidEvent,
    InvalidQuery,
    Clock,
    Storage,
}

impl From<sqlx::Error> for AuditError {
    fn from(_: sqlx::Error) -> Self {
        Self::Storage
    }
}

type Result<T> = std::result::Result<T, AuditError>;

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AuditQuery {
    pub(crate) actor: Option<AuditActor>,
    pub(crate) action: Option<AuditAction>,
    pub(crate) before_seq: Option<i64>,
    pub(crate) limit: u16,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct AuditPage {
    pub(crate) entries: Vec<AuditEntry>,
    pub(crate) next_before_seq: Option<i64>,
}

pub(crate) struct AuditLog {
    pool: SqlitePool,
}

impl AuditLog {
    pub(crate) async fn open(pool: SqlitePool) -> Result<Self> {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        let schema: Option<String> = sqlx::query_scalar(
            "SELECT sql FROM main.sqlite_schema WHERE name = 'skv_audit_events' AND type = 'table'",
        )
        .fetch_optional(&mut *tx)
        .await?;
        // Column names alone do not establish the AUTOINCREMENT contract.
        match schema.as_deref() {
            Some(CREATE_TABLE) => {}
            Some(_) => return Err(AuditError::Storage),
            None => {
                sqlx::query(CREATE_TABLE).execute(&mut *tx).await?;
            }
        }
        sqlx::query("CREATE INDEX IF NOT EXISTS main.skv_audit_events_actor_seq ON skv_audit_events (actor, seq)")
            .execute(&mut *tx)
            .await?;
        sqlx::query("CREATE INDEX IF NOT EXISTS main.skv_audit_events_action_seq ON skv_audit_events (action, seq)")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        Ok(Self { pool })
    }

    pub(crate) async fn record(&self, event: AuditEvent) -> Result<()> {
        if !event.action.accepts(event.object.as_ref()) {
            return Err(AuditError::InvalidEvent);
        }
        let actor = event.actor.encode()?;
        let source = event.source_ip.map(event::source_network).transpose()?;
        let object = event.object.as_ref().map(AuditObject::encode);
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| AuditError::Clock)?;
        let recorded_at_ms = i64::try_from(elapsed.as_millis()).map_err(|_| AuditError::Clock)?;

        sqlx::query(
            "INSERT INTO main.skv_audit_events (recorded_at_ms, actor, action, object, source)
             VALUES (?, ?, ?, ?, ?)",
        )
        .bind(recorded_at_ms)
        .bind(actor)
        .bind(event.action.code())
        .bind(object)
        .bind(source.map(|network| network.to_string()))
        .execute(&self.pool)
        .await?;
        // Login outcomes are reported by the listener even if auditing is unavailable.
        if !matches!(event.action, AuditAction::AdminLogin | AuditAction::AdminLoginFailed) {
            sfo_log::info!(target: "skv_server", "Audit recorded: {}", event.action.code());
        }
        Ok(())
    }

    pub(crate) async fn count_since(
        &self,
        action: AuditAction,
        from_ms: i64,
        to_ms: i64,
    ) -> Result<i64> {
        if from_ms < 0 || to_ms <= from_ms {
            return Err(AuditError::InvalidQuery);
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM main.skv_audit_events
             WHERE action = ? AND recorded_at_ms >= ? AND recorded_at_ms < ?",
        )
        .bind(action.code())
        .bind(from_ms)
        .bind(to_ms)
        .fetch_one(&self.pool)
        .await?;
        Ok(count)
    }

    pub(crate) async fn query(&self, query: AuditQuery) -> Result<AuditPage> {
        if !(1..=MAX_LIMIT).contains(&query.limit) || query.before_seq.is_some_and(|seq| seq <= 0) {
            return Err(AuditError::InvalidQuery);
        }
        let actor = query
            .actor
            .as_ref()
            .map(AuditActor::encode)
            .transpose()
            .map_err(|_| AuditError::InvalidQuery)?;
        let mut sql = QueryBuilder::new(SELECT);
        if actor.is_some() || query.action.is_some() || query.before_seq.is_some() {
            sql.push(" WHERE ");
            let mut conditions = sql.separated(" AND ");
            if let Some(actor) = actor {
                conditions.push("actor = ").push_bind_unseparated(actor);
            }
            if let Some(action) = query.action {
                conditions.push("action = ").push_bind_unseparated(action.code());
            }
            if let Some(seq) = query.before_seq {
                conditions.push("seq < ").push_bind_unseparated(seq);
            }
        }
        sql.push(" ORDER BY seq DESC LIMIT ")
            .push_bind(i64::from(query.limit) + 1);
        let rows = sql.build().fetch_all(&self.pool).await?;
        let limit = usize::from(query.limit);
        let next_before_seq = if rows.len() > limit {
            Some(rows[limit - 1].try_get("seq")?)
        } else {
            None
        };
        let entries = rows.iter().take(limit).map(decode_entry).collect::<Result<_>>()?;
        Ok(AuditPage { entries, next_before_seq })
    }
}

fn decode_entry(row: &SqliteRow) -> Result<AuditEntry> {
    let recorded_at_ms = row.try_get("recorded_at_ms")?;
    let actor = AuditActor::decode(row.try_get("actor")?)?;
    let action = AuditAction::decode(row.try_get("action")?)?;
    let object = row
        .try_get::<Option<&str>, _>("object")?
        .map(AuditObject::decode)
        .transpose()?;
    let source = row
        .try_get::<Option<&str>, _>("source")?
        .map(event::decode_source)
        .transpose()?;
    if recorded_at_ms < 0 || !action.accepts(object.as_ref()) {
        return Err(AuditError::Storage);
    }
    Ok(AuditEntry { recorded_at_ms, actor, action, object, source })
}
