//! One pool and one set of initialized stores per personal database.

use std::{
    path::Path,
    sync::Arc,
    time::Duration,
};

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};
use tokio::sync::OnceCell;
#[cfg(test)]
use tokio::{task::JoinHandle, time};

use crate::{
    alarm::{AlarmManager, AlarmPolicy},
    audit::AuditLog,
    client_credentials::{self, ClientCredentialManager, CredentialError},
    logging::{self, LogStore},
    notification::{NotificationError, NotificationStore},
};

#[cfg(test)]
mod tests;

/// Callers can use the published log without waiting for recovery or opening a pool.
pub(crate) type SharedAudit = Arc<OnceCell<Arc<AuditLog>>>;

/// Only fixed diagnostics may cross the audit boundary.
pub(crate) fn report_storage_error(message: &'static str) {
    sfo_log::error!(target: "skv_server", "{message}");
}

pub(crate) struct ServiceStorage {
    pub(crate) pool: SqlitePool,
    schema_ready: OnceCell<()>,
    pub(crate) audit: SharedAudit,
    pub(crate) logs: OnceCell<LogStore>,
    pub(crate) alarms: OnceCell<AlarmManager>,
    pub(crate) policy: OnceCell<AlarmPolicy>,
    pub(crate) notifications: OnceCell<NotificationStore>,
    clients: OnceCell<ClientCredentialManager>,
}

impl ServiceStorage {
    pub(crate) fn new(path: &Path) -> Self {
        Self::connect(path, true)
    }

    pub(crate) fn existing(path: &Path) -> Self {
        Self::connect(path, false)
    }

    fn connect(path: &Path, create: bool) -> Self {
        let options = SqliteConnectOptions::new()
            .filename(path)
            .create_if_missing(create)
            .busy_timeout(Duration::from_secs(1));
        let pool = SqlitePoolOptions::new()
            .max_connections(4)
            .min_connections(0)
            .idle_timeout(Duration::from_secs(30))
            .acquire_timeout(Duration::from_secs(3))
            .connect_lazy_with(options);
        Self {
            pool,
            schema_ready: OnceCell::new(),
            audit: SharedAudit::default(),
            logs: OnceCell::new(),
            alarms: OnceCell::new(),
            policy: OnceCell::new(),
            notifications: OnceCell::new(),
            clients: OnceCell::new(),
        }
    }

    pub(crate) async fn initialize(&self) -> Result<(), &'static str> {
        // Only the credentials schema may claim an empty database. Check the
        // file-level markers before allowing any other module to create tables.
        // A later module's retry must not take the write lock again for the
        // database-wide integrity check. A new server validates from scratch.
        self.schema_ready
            .get_or_try_init(|| client_credentials::initialize_schema(&self.pool))
            .await
            .map_err(|_| "could not initialize server database")?;
        self.audit
            .get_or_try_init(|| async { AuditLog::open(self.pool.clone()).await.map(Arc::new) })
            .await
            .map_err(|_| "could not initialize audit log")?;
        self.logs
            .get_or_try_init(|| async {
                logging::initialize_schema(&self.pool)
                    .await
                    .map(|()| LogStore::new(self.pool.clone()))
            })
            .await
            .map_err(|_| "could not initialize diagnostic log")?;
        self.alarms
            .get_or_try_init(|| AlarmManager::open(self.pool.clone()))
            .await
            .map_err(|_| "could not initialize alarm services")?;
        self.policy
            .get_or_try_init(|| AlarmPolicy::open(self.pool.clone()))
            .await
            .map_err(|_| "could not initialize alarm policy")?;
        self.notifications
            .get_or_try_init(|| async {
                NotificationStore::initialize_schema(&self.pool).await?;
                NotificationStore::open(self.pool.clone()).await
            })
            .await
            .map_err(|_| "could not initialize notification settings")?;
        Ok(())
    }

    pub(crate) async fn notifications(&self) -> Result<&NotificationStore, NotificationError> {
        self.notifications
            .get_or_try_init(|| NotificationStore::open(self.pool.clone()))
            .await
    }

    pub(crate) fn initialized_credentials(&self) -> Option<&ClientCredentialManager> {
        self.clients.get()
    }

    pub(crate) async fn credentials(&self) -> Result<&ClientCredentialManager, CredentialError> {
        self.clients
            .get_or_try_init(|| ClientCredentialManager::new(self.pool.clone()))
            .await
    }

    /// Try before accepting requests. On failure keep serving authentication
    /// and retry initialization only, without buffering login attempts.
    #[cfg(test)]
    pub(crate) async fn start(self: &Arc<Self>) -> Option<JoinHandle<()>> {
        let error = match time::timeout(Duration::from_secs(3), self.initialize()).await {
            Ok(Ok(())) => {
                sfo_log::info!(target: "skv_server", "Server database ready");
                return None;
            }
            Ok(Err(error)) => error,
            Err(_) => "server database initialization timed out",
        };
        sfo_log::warn!(target: "skv_server", "Storage degraded: {error}. Retrying every 2s");
        let storage = self.clone();
        Some(tokio::spawn(async move {
            loop {
                time::sleep(Duration::from_secs(2)).await;
                if storage.initialize().await.is_ok() {
                    sfo_log::info!(target: "skv_server", "Server database recovered");
                    break;
                }
            }
        }))
    }
}
