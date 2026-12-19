use std::{sync::Arc, time::Duration};

use http::{Method, StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use sfo_http::{
    errors::HttpResult,
    http_server::{HttpServer, Request},
    hyper_server::{HyperHttpServer, HyperRequest, HyperResponse},
};
use skv_server::account::{AdminAuthenticator, AdminIdentity};
use tokio::time::timeout;

use crate::{
    alarm::{
        AlarmDelivery, AlarmId, AlarmInstanceSummary, AlarmManager, AlarmManagerError,
        AlarmSendError, AlarmService, AlarmState, DeliveryOutcome, EmailAlarm, FeishuLarkAlarm,
        SecretRef, SmtpConfig, WeComAlarm,
    },
    audit::{AuditAction, AuditActor, AuditEvent, AuditObject},
    storage::{ServiceStorage, SharedAudit, report_storage_error},
};

const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 200;
const AUDIT_TIMEOUT: Duration = Duration::from_millis(500);

type Failure = (StatusCode, Value);

fn failure(status: StatusCode) -> Failure {
    (status, json!({"error": status.canonical_reason()}))
}

fn completed_failure(id: &AlarmId) -> Failure {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        json!({
            "error": StatusCode::SERVICE_UNAVAILABLE.canonical_reason(),
            "operation_completed": true,
            "id": id.as_str(),
        }),
    )
}

fn respond(result: Result<Value, Failure>) -> HttpResult<HyperResponse> {
    match result {
        Ok(value) => super::response_with(StatusCode::OK, value),
        Err((status, body)) => super::response_with(status, body),
    }
}

fn status(error: AlarmManagerError) -> StatusCode {
    match error {
        AlarmManagerError::InvalidConfig => StatusCode::BAD_REQUEST,
        AlarmManagerError::DuplicateId => StatusCode::CONFLICT,
        AlarmManagerError::UnknownId => StatusCode::NOT_FOUND,
        _ => StatusCode::SERVICE_UNAVAILABLE,
    }
}

fn send_reason(error: AlarmSendError) -> &'static str {
    match error {
        AlarmSendError::MissingCredential => "missing_credential",
        AlarmSendError::InvalidConfiguration => "invalid_configuration",
        AlarmSendError::Timeout => "timeout",
        AlarmSendError::Rejected => "rejected",
        AlarmSendError::Transport => "transport",
        AlarmSendError::Transient => "transient",
    }
}

fn state_name(state: AlarmState) -> &'static str {
    match state {
        AlarmState::Enabled => "enabled",
        AlarmState::Paused => "paused",
    }
}

fn channel_json(channel: &AlarmInstanceSummary) -> Value {
    json!({
        "id": channel.id.as_str(),
        "name": channel.name,
        "kind": channel.kind,
        "state": state_name(channel.state),
    })
}

fn delivery_json(delivery: &AlarmDelivery) -> Value {
    match delivery.outcome {
        DeliveryOutcome::Sent => json!({
            "id": delivery.id.as_str(),
            "outcome": "sent",
        }),
        DeliveryOutcome::SkippedPaused => json!({
            "id": delivery.id.as_str(),
            "outcome": "skipped_paused",
        }),
        DeliveryOutcome::Failed(error) => json!({
            "id": delivery.id.as_str(),
            "outcome": "failed",
            "reason": send_reason(error),
        }),
    }
}

fn manager(storage: &ServiceStorage) -> Result<&AlarmManager, Failure> {
    storage
        .alarms
        .get()
        .ok_or_else(|| failure(StatusCode::SERVICE_UNAVAILABLE))
}

fn id_param(request: &HyperRequest) -> Result<AlarmId, Failure> {
    request
        .param("id")
        .map_err(|_| failure(StatusCode::BAD_REQUEST))
        .and_then(|raw| AlarmId::new(raw.to_owned()).map_err(|_| failure(StatusCode::BAD_REQUEST)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ListParams {
    #[serde(default)]
    limit: Option<u32>,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    kind: Option<String>,
}

fn parse_kind(name: &str) -> Result<&'static str, Failure> {
    match name {
        "wecom" => Ok("wecom"),
        "feishu_lark" => Ok("feishu_lark"),
        "email" => Ok("email"),
        _ => Err(failure(StatusCode::BAD_REQUEST)),
    }
}

fn parse_state(name: &str) -> Result<AlarmState, Failure> {
    match name {
        "enabled" => Ok(AlarmState::Enabled),
        "paused" => Ok(AlarmState::Paused),
        _ => Err(failure(StatusCode::BAD_REQUEST)),
    }
}

struct Filter {
    state: Option<AlarmState>,
    kind: Option<&'static str>,
    limit: usize,
    cursor: Option<AlarmId>,
}

impl ListParams {
    fn into_filter(self) -> Result<Filter, Failure> {
        let limit = self.limit.unwrap_or(DEFAULT_LIMIT);
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(failure(StatusCode::BAD_REQUEST));
        }
        Ok(Filter {
            state: self
                .state
                .as_deref()
                .map(parse_state)
                .transpose()?,
            kind: self.kind.as_deref().map(parse_kind).transpose()?,
            limit: limit as usize,
            cursor: self
                .cursor
                .as_deref()
                .map(|text| {
                    AlarmId::new(text.to_owned())
                        .map_err(|_| failure(StatusCode::BAD_REQUEST))
                })
                .transpose()?,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    id: String,
    name: String,
    #[serde(rename = "type")]
    kind: String,
    config: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebhookConfigBody {
    webhook: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmailConfigBody {
    host: String,
    port: u16,
    from: String,
    recipients: Vec<String>,
    credentials: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ToggleBody {
    enabled: bool,
}

fn parse_webhook(config: Value) -> Result<SecretRef, Failure> {
    let config: WebhookConfigBody =
        serde_json::from_value(config).map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    SecretRef::new(config.webhook).map_err(|_| failure(StatusCode::BAD_REQUEST))
}

fn build_service(
    id: &AlarmId,
    name: &str,
    kind: &str,
    config: Value,
) -> Result<Box<dyn AlarmService>, Failure> {
    let invalid = || failure(StatusCode::BAD_REQUEST);
    match kind {
        "wecom" => {
            let webhook = parse_webhook(config)?;
            WeComAlarm::new(id.clone(), name.to_owned(), webhook)
                .map(|service| Box::new(service) as Box<dyn AlarmService>)
                .map_err(|_| invalid())
        }
        "feishu_lark" => {
            let webhook = parse_webhook(config)?;
            FeishuLarkAlarm::new(id.clone(), name.to_owned(), webhook)
                .map(|service| Box::new(service) as Box<dyn AlarmService>)
                .map_err(|_| invalid())
        }
        "email" => {
            let config: EmailConfigBody =
                serde_json::from_value(config).map_err(|_| invalid())?;
            let credentials =
                SecretRef::new(config.credentials).map_err(|_| invalid())?;
            EmailAlarm::new(
                id.clone(),
                name.to_owned(),
                SmtpConfig {
                    host: config.host,
                    port: config.port,
                    from: config.from,
                    recipients: config.recipients,
                    credentials,
                },
            )
            .map(|service| Box::new(service) as Box<dyn AlarmService>)
            .map_err(|_| invalid())
        }
        _ => Err(invalid()),
    }
}

async fn record_audit(audit: &SharedAudit, identity: &AdminIdentity, id: &AlarmId) -> bool {
    let Some(log) = audit.get() else {
        report_storage_error("alarm channel audit unavailable");
        return false;
    };
    let event = AuditEvent {
        actor: AuditActor::Administrator(identity.subject().to_owned()),
        action: AuditAction::AlarmChannelChanged,
        object: Some(AuditObject::AlarmChannel(id.clone())),
        source_ip: None,
    };
    match timeout(AUDIT_TIMEOUT, log.record(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            report_storage_error("alarm channel audit write failed");
            false
        }
        Err(_) => {
            report_storage_error("alarm channel audit write timed out");
            false
        }
    }
}

async fn list(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let filter = request
        .query::<ListParams>()
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?
        .into_filter()?;
    let all = manager(storage.as_ref())?.list().await;
    let total = all.len();
    let enabled = all
        .iter()
        .filter(|channel| channel.state == AlarmState::Enabled)
        .count();

    let mut selected: Vec<&AlarmInstanceSummary> = all
        .iter()
        .filter(|channel| {
            filter.state.is_none_or(|state| channel.state == state)
                && filter.kind.is_none_or(|kind| channel.kind == kind)
                && filter
                    .cursor
                    .as_ref()
                    .is_none_or(|cursor| channel.id > *cursor)
        })
        .collect();
    selected.sort_by(|left, right| left.id.cmp(&right.id));
    let more = selected.len() > filter.limit;
    let page = &selected[..selected.len().min(filter.limit)];
    let entries: Vec<Value> = page.iter().map(|channel| channel_json(channel)).collect();
    let next_cursor = more
        .then(|| page.last().map(|channel| channel.id.as_str().to_owned()))
        .flatten();
    Ok(json!({
        "channels": entries,
        "next_cursor": next_cursor,
        "summary": {
            "total": total,
            "enabled": enabled,
            "paused": total - enabled,
        },
    }))
}

async fn create(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let body: CreateBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let id = AlarmId::new(body.id).map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let kind = parse_kind(&body.kind)?;
    let service = build_service(&id, &body.name, kind, body.config)?;
    manager(storage.as_ref())?
        .add(service)
        .await
        .map_err(|error| failure(status(error)))?;
    if !record_audit(&storage.audit, &identity, &id).await {
        return Err(completed_failure(&id));
    }
    Ok(json!({
        "id": id.as_str(),
        "name": body.name,
        "kind": kind,
        "state": "enabled",
    }))
}

async fn toggle(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = id_param(&request)?;
    let body: ToggleBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    let manager = manager(storage.as_ref())?;
    let requested = if body.enabled {
        AlarmState::Enabled
    } else {
        AlarmState::Paused
    };
    let (channel, changed) = manager
        .set_state(&id, requested)
        .await
        .map_err(|error| failure(status(error)))?;
    if changed && !record_audit(&storage.audit, &identity, &id).await {
        return Err(completed_failure(&id));
    }
    Ok(channel_json(&channel))
}

async fn test_one(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let id = id_param(&request)?;
    let delivery = manager(storage.as_ref())?
        .test_send(&id)
        .await
        .map_err(|error| failure(status(error)))?;
    Ok(delivery_json(&delivery))
}

async fn test_all(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &Arc<ServiceStorage>,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let deliveries = manager(storage.as_ref())?.test_all().await;
    let mut sent = 0;
    let mut failed = 0;
    let mut skipped = 0;
    for delivery in &deliveries {
        match delivery.outcome {
            DeliveryOutcome::Sent => sent += 1,
            DeliveryOutcome::Failed(_) => failed += 1,
            DeliveryOutcome::SkippedPaused => skipped += 1,
        }
    }
    let channels: Vec<Value> = deliveries.iter().map(delivery_json).collect();
    Ok(json!({
        "channels": channels,
        "summary": {
            "sent": sent,
            "failed": failed,
            "skipped_paused": skipped,
        },
    }))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: Arc<AdminAuthenticator>,
    storage: Arc<ServiceStorage>,
) {
    let channels_route = "/api/admin/v1/alarms/channels";
    let detail_route = "/api/admin/v1/alarms/channels/:id";
    let test_route = "/api/admin/v1/alarms/channels/:id/test";
    let test_all_route = "/api/admin/v1/alarms/test";

    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(channels_route, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(list(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(channels_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(create(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(detail_route, Method::PATCH, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(toggle(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(test_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(test_one(request, &auth, &storage).await) }
        });
    }
    {
        server.serve(test_all_route, Method::POST, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(test_all(request, &auth, &storage).await) }
        });
    }
}
