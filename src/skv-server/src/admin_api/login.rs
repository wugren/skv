use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use skv_server::account::{LoginEvent, LoginEventListener, LoginOutcome};
use tokio::time::timeout;

use crate::{
    audit::{AuditAction, AuditActor, AuditEvent, AuditObject},
    notification::{
        LoginNotificationFacts, LoginNotificationOutcome, dispatch_login_notification,
    },
    storage::{ServiceStorage, report_storage_error},
};

#[cfg(test)]
mod tests;

const WRITE_TIMEOUT: Duration = Duration::from_millis(500);

pub(super) struct LoginAudit {
    storage: Arc<ServiceStorage>,
}

impl LoginAudit {
    pub(super) fn new(storage: Arc<ServiceStorage>) -> Self {
        Self { storage }
    }

    fn spawn_notification(&self, facts: LoginNotificationFacts) {
        let storage = self.storage.clone();
        tokio::spawn(async move {
            dispatch_login_notification(
                storage.notifications.get(),
                storage.alarms.get(),
                facts,
            )
            .await;
        });
    }
}

#[async_trait::async_trait]
impl LoginEventListener for LoginAudit {
    async fn on_login(&self, event: LoginEvent) {
        self.record(to_audit(event)).await;
        let outcome = match event.outcome {
            LoginOutcome::Succeeded { subject } => LoginNotificationOutcome::Succeeded {
                subject: subject.to_owned(),
            },
            LoginOutcome::Failed => LoginNotificationOutcome::Failed,
        };
        if let Some(occurred_at_ms) = now_ms() {
            self.spawn_notification(LoginNotificationFacts {
                outcome,
                source_ip: event.source_ip,
                occurred_at_ms,
            });
        }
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
        let outcome = match operator {
            Some(subject) => LoginNotificationOutcome::Succeeded {
                subject: subject.to_owned(),
            },
            None => LoginNotificationOutcome::Failed,
        };
        if let Some(occurred_at_ms) = now_ms() {
            self.spawn_notification(LoginNotificationFacts {
                outcome,
                source_ip,
                occurred_at_ms,
            });
        }
    }
}

fn now_ms() -> Option<i64> {
    let elapsed = SystemTime::now().duration_since(UNIX_EPOCH).ok()?;
    i64::try_from(elapsed.as_millis()).ok()
}

impl LoginAudit {
    async fn record(&self, event: AuditEvent) {
        if matches!(event.action, AuditAction::AdminLogin) {
            sfo_log::info!(target: "skv_server", "Administrator login succeeded");
        } else {
            sfo_log::warn!(target: "skv_server", "Administrator login failed");
        }
        let Some(log) = self.storage.audit.get() else {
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

pub(super) struct PersonalLogin(pub Arc<crate::users::Users>);

#[async_trait::async_trait]
impl LoginEventListener for PersonalLogin {
    async fn prepare_login(&self, user: &str, source: Option<std::net::IpAddr>) -> bool {
        use skv_server::account::AppLoginListener;
        let Ok(personal) = self.0.login(user).await else {
            return false;
        };
        LoginAudit::new(personal.storage.clone())
            .on_app_login(Some(user), source)
            .await;
        true
    }
    async fn on_login(&self, event: LoginEvent) {
        if matches!(event.outcome, LoginOutcome::Failed) {
            sfo_log::warn!(target: "skv_server", "Local login denied");
        }
    }
}

#[async_trait::async_trait]
impl skv_server::account::AppLoginListener for PersonalLogin {
    async fn denied(&self, user: &str) {
        if self.0.denied(user).await.is_err() {
            report_storage_error("revocation cleanup pending");
        }
    }
    async fn prepare_user(
        &self,
        user: &str,
        did: &str,
    ) -> Result<(), skv_server::account::AdminAuthError> {
        use skv_server::account::AdminAuthError;
        self.0
            .app_login(user, did)
            .await
            .map(|_| ())
            .map_err(|status| {
                if status == http::StatusCode::FORBIDDEN {
                    AdminAuthError::InvalidCredentials
                } else {
                    AdminAuthError::Unavailable
                }
            })
    }
    async fn on_app_login(&self, user: Option<&str>, source: Option<std::net::IpAddr>) {
        if let Some(user) = user {
            if let Ok(access) = self.0.access(user).await {
                LoginAudit::new(access.user.storage.clone())
                    .on_app_login(Some(user), source)
                    .await;
            }
        } else {
            sfo_log::warn!(target: "skv_server", "Platform login denied");
        }
    }
}
