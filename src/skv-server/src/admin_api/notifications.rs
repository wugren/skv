use std::time::Duration;

use http::{Method, StatusCode};
use serde::{Deserialize, Deserializer};
use serde_json::{Value, json};
use sfo_http::{
    errors::HttpResult,
    http_server::{HttpServer, Request},
    hyper_server::{HyperHttpServer, HyperRequest, HyperResponse},
};
use skv_server::account::{AdminAuthenticator, AdminIdentity};
use tokio::time::timeout;

use crate::{
    alarm::ChannelName,
    audit::{AuditAction, AuditActor, AuditEvent, AuditObject},
    notification::{NotificationError, NotificationSetting, SettingPatch},
    storage::{ServiceStorage, SharedAudit, report_storage_error},
};

const AUDIT_TIMEOUT: Duration = Duration::from_millis(500);

type Failure = (StatusCode, Value);

fn failure(status: StatusCode) -> Failure {
    (status, json!({"error": status.canonical_reason()}))
}

fn store_failure(error: NotificationError) -> Failure {
    match error {
        NotificationError::InvalidConfig => failure(StatusCode::BAD_REQUEST),
        _ => failure(StatusCode::SERVICE_UNAVAILABLE),
    }
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

pub(super) fn parse_channels(raw: Vec<String>) -> Result<Vec<ChannelName>, Failure> {
    NotificationSetting::normalize_channels(raw)
        .map_err(|_| failure(StatusCode::BAD_REQUEST))
}

pub(super) async fn validate_channels_exist(
    storage: &ServiceStorage,
    channels: &[ChannelName],
) -> Result<(), Failure> {
    if channels.is_empty() {
        return Ok(());
    }
    let manager = storage
        .alarms
        .get()
        .ok_or_else(|| failure(StatusCode::SERVICE_UNAVAILABLE))?;
    let available = manager.list().await;
    let exists = channels
        .iter()
        .all(|channel| available.iter().any(|item| &item.name == channel));
    if exists {
        Ok(())
    } else {
        Err(failure(StatusCode::BAD_REQUEST))
    }
}

fn setting_json(setting: &NotificationSetting) -> Value {
    json!({
        "notify_on_login": setting.enabled,
        "notify_channels": setting.channels.iter().map(ChannelName::as_str).collect::<Vec<_>>(),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginNotificationPatchBody {
    #[serde(default, deserialize_with = "present")]
    notify_on_login: Option<Option<bool>>,
    #[serde(default, deserialize_with = "present")]
    notify_channels: Option<Option<Vec<String>>>,
}

fn respond(result: Result<Value, Failure>) -> HttpResult<HyperResponse> {
    match result {
        Ok(value) => super::response_with(StatusCode::OK, value),
        Err((status, body)) => super::response_with(status, body),
    }
}

async fn record_audit(
    audit: &SharedAudit,
    identity: &AdminIdentity,
    action: AuditAction,
    object: AuditObject,
) -> bool {
    let Some(log) = audit.get() else {
        report_storage_error("notification settings audit unavailable");
        return false;
    };
    let event = AuditEvent {
        actor: AuditActor::Administrator(identity.subject().to_owned()),
        action,
        object: Some(object),
        source_ip: None,
    };
    match timeout(AUDIT_TIMEOUT, log.record(event)).await {
        Ok(Ok(())) => true,
        Ok(Err(_)) => {
            report_storage_error("notification settings audit write failed");
            false
        }
        Err(_) => {
            report_storage_error("notification settings audit write timed out");
            false
        }
    }
}

async fn get_admin_login(
    request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &ServiceStorage,
) -> Result<Value, Failure> {
    super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let store = storage
        .notifications()
        .await
        .map_err(store_failure)?;
    let setting = store
        .admin_login_setting()
        .await
        .map_err(store_failure)?;
    Ok(setting_json(&setting))
}

async fn patch_admin_login(
    mut request: HyperRequest,
    auth: &AdminAuthenticator,
    storage: &ServiceStorage,
) -> Result<Value, Failure> {
    let identity = super::authenticate(&request, auth)
        .await
        .map_err(failure)?;
    let body: LoginNotificationPatchBody = request
        .body_json()
        .await
        .map_err(|_| failure(StatusCode::BAD_REQUEST))?;
    if body.notify_on_login.is_none() && body.notify_channels.is_none() {
        return Err(failure(StatusCode::BAD_REQUEST));
    }
    let enabled = match body.notify_on_login {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(value)) => Some(value),
    };
    let channels = match body.notify_channels {
        None => None,
        Some(None) => return Err(failure(StatusCode::BAD_REQUEST)),
        Some(Some(raw)) => {
            let channels = parse_channels(raw)?;
            validate_channels_exist(storage, &channels).await?;
            Some(channels)
        }
    };
    let store = storage.notifications().await.map_err(store_failure)?;
    let (setting, changed) = store
        .update_admin_login_setting(SettingPatch {
            enabled,
            channels,
        })
        .await
        .map_err(store_failure)?;
    if changed
        && !record_audit(
            &storage.audit,
            &identity,
            AuditAction::AdminLoginNotificationChanged,
            AuditObject::ManagementAccount,
        )
        .await
    {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            json!({
                "error": StatusCode::SERVICE_UNAVAILABLE.canonical_reason(),
                "operation_completed": true,
            }),
        ));
    }
    Ok(setting_json(&setting))
}

pub(super) fn register(
    server: &mut HyperHttpServer,
    auth: std::sync::Arc<AdminAuthenticator>,
    storage: std::sync::Arc<ServiceStorage>,
) {
    let route = "/api/admin/v1/alarms/admin-login-notification";
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(route, Method::GET, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(get_admin_login(request, &auth, &storage).await) }
        });
    }
    {
        let auth = auth.clone();
        let storage = storage.clone();
        server.serve(route, Method::PATCH, move |request| {
            let auth = auth.clone();
            let storage = storage.clone();
            async move { respond(patch_admin_login(request, &auth, &storage).await) }
        });
    }
}
