use std::time::Duration;

use skv_server::account::{LoginEvent, LoginEventListener, LoginOutcome};
use tokio::time::timeout;

use crate::{
    audit::{AuditAction, AuditActor, AuditEvent, AuditObject},
    storage::{SharedAudit, report_storage_error},
};

#[cfg(test)]
mod tests;

const WRITE_TIMEOUT: Duration = Duration::from_millis(500);

pub(super) struct LoginAudit(pub(super) SharedAudit);

#[async_trait::async_trait]
impl LoginEventListener for LoginAudit {
    async fn on_login(&self, event: LoginEvent) {
        self.record(to_audit(event)).await;
    }
}

#[async_trait::async_trait]
impl skv_server::account::AppLoginListener for LoginAudit {
    async fn on_app_login(&self, operator: Option<&str>, source_ip: Option<std::net::IpAddr>) {
        let (actor, action) = operator.map_or(
            (AuditActor::Unknown, AuditAction::AdminLoginFailed),
            |user| (AuditActor::Administrator(user.into()), AuditAction::AdminLogin),
        );
        self.record(AuditEvent {
            actor, action, object: Some(AuditObject::ManagementAccount), source_ip,
        }).await;
    }
}

impl LoginAudit {
    async fn record(&self, event: AuditEvent) {
        if matches!(event.action, AuditAction::AdminLogin) {
            sfo_log::info!(target: "skv_server", "Administrator login succeeded");
        } else {
            sfo_log::warn!(target: "skv_server", "Administrator login failed");
        }
        let Some(log) = self.0.get() else {
            report_storage_error("login audit unavailable");
            return;
        };
        // A timed-out write may already have committed. Never retry it or
        // replace the authentication result with a storage error.
        match timeout(WRITE_TIMEOUT, log.record(event)).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => report_storage_error("login audit write failed"),
            Err(_) => report_storage_error("login audit write timed out"),
        }
    }
}

fn to_audit(event: LoginEvent) -> AuditEvent {
    let (actor, action) = match event.outcome {
        LoginOutcome::Succeeded { subject } => (
            AuditActor::Administrator(subject.to_owned()),
            AuditAction::AdminLogin,
        ),
        LoginOutcome::Failed => (AuditActor::Unknown, AuditAction::AdminLoginFailed),
    };
    AuditEvent {
        actor,
        action,
        object: Some(AuditObject::ManagementAccount),
        source_ip: event.source_ip,
    }
}
