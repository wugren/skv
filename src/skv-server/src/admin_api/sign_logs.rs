use std::{net::IpAddr, sync::Arc};

use http::{Method, StatusCode};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sfo_http::{
    http_server::{HttpServer, Request},
    hyper_server::{HyperHttpServer, HyperRequest},
};
use skv_server::account::AdminAuthenticator;

use crate::{
    logging::{
        ClientId, DEFAULT_LIMIT, KeyId, LogEntry, LogError, LogFilter, Outcome, ReasonCode,
        SignQuery, SigningMode, id_hex,
    },
    storage::ServiceStorage,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    from_ms: i64,
    to_ms: i64,
    #[serde(default, deserialize_with = "present")]
    outcome: Option<String>,
    #[serde(default, deserialize_with = "present")]
    client_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    key_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    source_ip: Option<IpAddr>,
    #[serde(default, deserialize_with = "present")]
    reason_code: Option<String>,
    #[serde(default, deserialize_with = "present")]
    limit: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    cursor: Option<String>,
}

// serde_qs treats empty Option values as absent. Only missing fields should default to None.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn parse_id(text: &str) -> Result<[u8; 16], StatusCode> {
    if text.len() != 32 || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut bytes = [0; 16];
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[i * 2..i * 2 + 2], 16)
            .map_err(|_| StatusCode::BAD_REQUEST)?;
    }
    Ok(bytes)
}

fn decimal(value: &str) -> Result<i64, StatusCode> {
    if !value.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    value.parse().map_err(|_| StatusCode::BAD_REQUEST)
}

fn cursor(value: &str) -> Result<(i64, i64), StatusCode> {
    let (ms, id) = value.split_once('.').ok_or(StatusCode::BAD_REQUEST)?;
    Ok((decimal(ms)?, decimal(id)?))
}

impl Params {
    fn into_query(self) -> Result<SignQuery, StatusCode> {
        let query = SignQuery {
            filter: LogFilter {
                from_ms: self.from_ms,
                to_ms: self.to_ms,
                outcome: self.outcome.as_deref().map(Outcome::parse).transpose()
                    .map_err(|_| StatusCode::BAD_REQUEST)?,
                client_id: self.client_id.as_deref().map(parse_id).transpose()?.map(ClientId),
                key_id: self.key_id.as_deref().map(parse_id).transpose()?.map(KeyId),
            },
            source_ip: self.source_ip,
            reason_code: self.reason_code.as_deref().map(ReasonCode::parse).transpose()
                .map_err(|_| StatusCode::BAD_REQUEST)?,
            limit: self.limit.unwrap_or(DEFAULT_LIMIT),
            before: self.cursor.as_deref().map(cursor).transpose()?,
        };
        query.validate().map_err(|_| StatusCode::BAD_REQUEST)?;
        Ok(query)
    }
}

fn entry(id: i64, row: LogEntry) -> Value {
    json!({
        "log_id": id,
        "occurred_at_ms": row.occurred_at_ms,
        "event_kind": row.event_kind.code(),
        "outcome": row.outcome.code(),
        "client_id": row.client_id.map(|id| id_hex(id.0)),
        "key_id": row.key_id.map(|id| id_hex(id.0)),
        "source_ip": row.source_ip,
        "duration_ms": row.duration_ms,
        "reason_code": row.reason_code.map(ReasonCode::code),
        "signing_mode": row.signing_mode.map(SigningMode::code),
    })
}

fn status(error: LogError) -> StatusCode {
    match error {
        LogError::InvalidInput => StatusCode::BAD_REQUEST,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn query(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &ServiceStorage,
) -> Result<Value, StatusCode> {
    super::authenticate(&request, auth).await?;
    let store = || storage.logs.get().ok_or(StatusCode::SERVICE_UNAVAILABLE);
    if let Ok(raw) = request.param("log_id") {
        let id = decimal(raw)?;
        if id <= 0 {
            return Err(StatusCode::BAD_REQUEST);
        }
        let row = store()?.sign_log(id).await.map_err(status)?
            .ok_or(StatusCode::NOT_FOUND)?;
        return Ok(entry(id, row));
    }

    let filter = request.query::<Params>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .into_query()?;
    let (rows, next) = store()?.query_sign_logs(filter).await.map_err(status)?;
    let entries: Vec<_> = rows.into_iter().map(|(id, row)| entry(id, row)).collect();
    let next_cursor = next.map(|c| format!("{}.{}", c.occurred_at_ms, c.log_id));
    Ok(json!({"entries": entries, "next_cursor": next_cursor}))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
) {
    for path in ["/api/admin/v1/sign-logs", "/api/admin/v1/sign-logs/:log_id"] {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(path, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { super::response(query(request, &auth, &storage).await) }
        });
    }
}
