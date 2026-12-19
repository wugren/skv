use std::sync::Arc;

use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sfo_http::{
    http_server::{HttpServer, Request},
    hyper_server::{HyperHttpServer, HyperRequest},
};
use skv_server::account::AdminAuthenticator;

use crate::audit::{AuditAction, AuditActor, AuditEntry, AuditError, AuditQuery};
use crate::storage::SharedAudit;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Params {
    actor: Option<String>,
    action: Option<String>,
    before_seq: Option<i64>,
    limit: u16,
}

impl Params {
    fn into_query(self) -> Result<AuditQuery, AuditError> {
        Ok(AuditQuery {
            actor: self.actor.as_deref().map(AuditActor::decode).transpose()?,
            action: self
                .action
                .as_deref()
                .map(AuditAction::decode)
                .transpose()?,
            before_seq: self.before_seq,
            limit: self.limit,
        })
    }
}

fn entry(row: AuditEntry) -> Result<Value, AuditError> {
    Ok(json!({
        "recorded_at_ms": row.recorded_at_ms,
        "actor": row.actor.encode()?,
        "action": row.action.code(),
        "object": row.object.as_ref().map(|object| object.encode()),
        "source": row.source.map(|source| source.to_string()),
    }))
}

async fn query(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    audit: &SharedAudit,
) -> Result<Value, StatusCode> {
    super::authenticate(&request, auth).await?;

    let filter = request
        .query::<Params>()
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .into_query()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let log = audit.get().ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let page = log.query(filter).await.map_err(|error| match error {
        AuditError::InvalidQuery => StatusCode::BAD_REQUEST,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    })?;
    let entries = page
        .entries
        .into_iter()
        .map(entry)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    Ok(json!({"entries": entries, "next_before_seq": page.next_before_seq}))
}

pub(super) fn register(server: &mut HyperHttpServer, auth: Arc<AdminAuthenticator>, audit: SharedAudit) {
    server.serve("/api/admin/v1/audit-events", Method::GET, move |request| {
        let auth = auth.clone();
        let audit = audit.clone();
        async move { super::response(query(request, &auth, &audit).await) }
    });
}
