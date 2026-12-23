use super::{
    AlarmManagerError, AlarmMessage, AlarmSendError, AlarmService, AlarmState, AlarmTargets,
    ChannelName, identifier,
};
use futures_util::{StreamExt, stream};
use sqlx::{Row, SqlitePool};
use std::{
    collections::{HashMap, HashSet, VecDeque, hash_map::Entry as MapEntry},
    future::poll_fn,
    sync::{
        Arc, Mutex as SyncMutex, OnceLock,
        mpsc::SyncSender,
    },
    task::Poll,
    time::Duration,
};
use tokio::{sync::Mutex, time};

const MAX_CONFIG: usize = 16 * 1024;
const MAX_PARALLEL_SENDS: usize = 16;
const MAX_FAILURES: usize = 256;
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(6);
const RETRY_DELAY: Duration = Duration::from_millis(100);

pub(crate) type AlarmLoader =
    fn(ChannelName, &[u8]) -> Result<Box<dyn AlarmService>, AlarmManagerError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AlarmInstanceSummary {
    pub(crate) name: ChannelName,
    pub(crate) kind: &'static str,
    pub(crate) state: AlarmState,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeliveryOutcome {
    Sent,
    SkippedPaused,
    Failed(AlarmSendError),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AlarmDelivery {
    pub(crate) name: ChannelName,
    pub(crate) outcome: DeliveryOutcome,
}

#[derive(Clone)]
struct ManagedService {
    service: Arc<dyn AlarmService>,
    state: AlarmState,
    generation: Arc<()>,
}

impl ManagedService {
    fn new(service: Box<dyn AlarmService>, state: AlarmState) -> Self {
        Self {
            service: Arc::from(service),
            state,
            generation: Arc::new(()),
        }
    }
}

struct Inner {
    pool: SqlitePool,
    services: Mutex<HashMap<ChannelName, ManagedService>>,
    failures: SyncMutex<VecDeque<AlarmDelivery>>,
    diagnostics: Option<SyncSender<String>>,
}

#[derive(Clone)]
pub(crate) struct AlarmManager {
    inner: Arc<Inner>,
}

enum Mutation {
    Add(Box<dyn AlarmService>),
    Remove(ChannelName),
}

impl AlarmManager {
    fn loaders() -> &'static SyncMutex<HashMap<&'static str, AlarmLoader>> {
        static LOADERS: OnceLock<SyncMutex<HashMap<&'static str, AlarmLoader>>> = OnceLock::new();
        LOADERS.get_or_init(Default::default)
    }

    pub(crate) fn register_loader(
        kind: &'static str,
        loader: AlarmLoader,
    ) -> Result<(), AlarmManagerError> {
        if !identifier(kind) {
            return Err(AlarmManagerError::InvalidConfig);
        }
        let mut loaders = Self::loaders()
            .lock()
            .map_err(|_| AlarmManagerError::RegistryUnavailable)?;
        match loaders.entry(kind) {
            MapEntry::Vacant(slot) => {
                slot.insert(loader);
                Ok(())
            }
            MapEntry::Occupied(_) => Err(AlarmManagerError::DuplicateChannel),
        }
    }

    fn loader_for(kind: &str) -> Result<AlarmLoader, AlarmManagerError> {
        Self::loaders()
            .lock()
            .map_err(|_| AlarmManagerError::RegistryUnavailable)?
            .get(kind)
            .copied()
            .ok_or(AlarmManagerError::UnknownChannel)
    }

    async fn verify_schema(pool: &SqlitePool) -> Result<(), AlarmManagerError> {
        let rows = sqlx::query("PRAGMA table_info(skv_alarm_service_v1)")
            .fetch_all(pool)
            .await?;
        let mut columns = Vec::new();
        let mut primary = Vec::new();
        for row in rows {
            let name: String = row.try_get("name")?;
            let pk: i64 = row.try_get("pk")?;
            if pk != 0 {
                primary.push(name.clone());
            }
            columns.push(name);
        }
        let expected = ["name", "kind", "config", "enabled"];
        let valid = columns.len() == expected.len()
            && expected
                .iter()
                .all(|column| columns.iter().any(|name| name == column))
            && primary.len() == 1
            && primary[0] == "name";
        if valid {
            Ok(())
        } else {
            Err(AlarmManagerError::InvalidConfig)
        }
    }

    pub(super) async fn restore(
        pool: SqlitePool,
        diagnostics: Option<SyncSender<String>>,
    ) -> Result<Self, AlarmManagerError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS skv_alarm_service_v1 (
                name TEXT PRIMARY KEY NOT NULL,
                kind TEXT NOT NULL,
                config BLOB NOT NULL CHECK(length(config) BETWEEN 1 AND 16384),
                enabled INTEGER NOT NULL CHECK(enabled IN (0, 1))
            )",
        )
        .execute(&pool)
        .await?;
        Self::verify_schema(&pool).await?;

        let rows =
            sqlx::query("SELECT name, kind, config, enabled FROM skv_alarm_service_v1")
                .fetch_all(&pool)
                .await?;
        let mut services = HashMap::new();
        for row in rows {
            let name = ChannelName::new(row.try_get::<String, _>("name")?)?;
            let kind: String = row.try_get("kind")?;
            let config: Vec<u8> = row.try_get("config")?;
            let state = match row.try_get::<i64, _>("enabled")? {
                0 => AlarmState::Paused,
                1 => AlarmState::Enabled,
                _ => return Err(AlarmManagerError::InvalidConfig),
            };
            let service = Self::decode_service(&name, &kind, &config)?;
            if services
                .insert(name, ManagedService::new(service, state))
                .is_some()
            {
                return Err(AlarmManagerError::DuplicateId);
            }
        }
        Ok(Self {
            inner: Arc::new(Inner {
                pool,
                services: Mutex::new(services),
                failures: SyncMutex::new(VecDeque::new()),
                diagnostics,
            }),
        })
    }

    fn decode_service(
        name: &ChannelName,
        kind: &str,
        config: &[u8],
    ) -> Result<Box<dyn AlarmService>, AlarmManagerError> {
        if config.is_empty() || config.len() > MAX_CONFIG {
            return Err(AlarmManagerError::InvalidConfig);
        }
        let service = Self::loader_for(kind)?(name.clone(), config)?;
        if service.name() != name || service.kind() != kind {
            return Err(AlarmManagerError::InvalidConfig);
        }
        Ok(service)
    }

    pub(crate) async fn add(
        &self,
        service: Box<dyn AlarmService>,
    ) -> Result<(), AlarmManagerError> {
        self.mutate(Mutation::Add(service)).await
    }

    pub(crate) async fn list(&self) -> Vec<AlarmInstanceSummary> {
        let services = self.inner.services.lock().await;
        let mut result: Vec<_> = services
            .iter()
            .map(|(name, managed)| AlarmInstanceSummary {
                name: name.clone(),
                kind: managed.service.kind(),
                state: managed.state,
            })
            .collect();
        result.sort_by(|a, b| a.name.cmp(&b.name));
        result
    }

    pub(crate) async fn remove(&self, name: &ChannelName) -> Result<(), AlarmManagerError> {
        self.mutate(Mutation::Remove(name.clone())).await
    }

    pub(crate) async fn pause(&self, name: &ChannelName) -> Result<(), AlarmManagerError> {
        self.set_state(name, AlarmState::Paused).await.map(|_| ())
    }

    pub(crate) async fn resume(&self, name: &ChannelName) -> Result<(), AlarmManagerError> {
        self.set_state(name, AlarmState::Enabled).await.map(|_| ())
    }

    /// The summary and change flag describe the same serialized operation.
    pub(crate) async fn set_state(
        &self,
        name: &ChannelName,
        state: AlarmState,
    ) -> Result<(AlarmInstanceSummary, bool), AlarmManagerError> {
        let inner = self.inner.clone();
        let name = name.clone();
        tokio::spawn(async move {
            let mut services = inner.services.lock().await;
            let service = services.get_mut(&name).ok_or(AlarmManagerError::UnknownId)?;
            let changed = service.state != state;
            if changed {
                let result = sqlx::query("UPDATE skv_alarm_service_v1 SET enabled = ? WHERE name = ?")
                    .bind(i64::from(state == AlarmState::Enabled))
                    .bind(name.as_str())
                    .execute(&inner.pool)
                    .await?;
                if result.rows_affected() != 1 {
                    return Err(AlarmManagerError::Storage);
                }
                service.state = state;
                service.generation = Arc::new(());
            }
            let summary = AlarmInstanceSummary {
                name: name.clone(),
                kind: service.service.kind(),
                state,
            };
            Ok((summary, changed))
        })
        .await
        .map_err(|_| AlarmManagerError::Storage)?
    }

    async fn mutate(&self, mutation: Mutation) -> Result<(), AlarmManagerError> {
        // Once started, a write publishes its result even if the caller drops its future.
        let inner = self.inner.clone();
        tokio::spawn(async move {
            let mut services = inner.services.lock().await;
            match mutation {
                Mutation::Add(service) => {
                    let name = service.name().clone();
                    if services.contains_key(&name) {
                        return Err(AlarmManagerError::DuplicateId);
                    }
                    let config = service.encode_config()?;
                    // Refuse records that the same registered loader would reject on restart.
                    Self::decode_service(&name, service.kind(), &config)?;
                    let result = sqlx::query(
                        "INSERT INTO skv_alarm_service_v1 (name, kind, config, enabled)
                         VALUES (?, ?, ?, 1) ON CONFLICT(name) DO NOTHING",
                    )
                    .bind(name.as_str())
                    .bind(service.kind())
                    .bind(config)
                    .execute(&inner.pool)
                    .await?;
                    if result.rows_affected() != 1 {
                        return Err(AlarmManagerError::DuplicateId);
                    }
                    services.insert(name, ManagedService::new(service, AlarmState::Enabled));
                }
                Mutation::Remove(name) => {
                    if !services.contains_key(&name) {
                        return Err(AlarmManagerError::UnknownId);
                    }
                    let result = sqlx::query("DELETE FROM skv_alarm_service_v1 WHERE name = ?")
                        .bind(name.as_str())
                        .execute(&inner.pool)
                        .await?;
                    if result.rows_affected() != 1 {
                        return Err(AlarmManagerError::Storage);
                    }
                    services.remove(&name);
                }
            }
            Ok(())
        })
        .await
        .map_err(|_| AlarmManagerError::Storage)?
    }

    pub(crate) async fn dispatch(
        &self,
        message: &AlarmMessage,
        targets: AlarmTargets<'_>,
    ) -> Vec<AlarmDelivery> {
        let selected: Option<HashSet<_>> = match targets {
            AlarmTargets::AllEnabled => None,
            AlarmTargets::Selected(names) => Some(names.iter().collect()),
        };
        let snapshot: Vec<_> = self
            .inner
            .services
            .lock()
            .await
            .iter()
            .filter(|(name, managed)| {
                managed.state == AlarmState::Enabled
                    && selected.as_ref().is_none_or(|names| names.contains(*name))
            })
            .map(|(name, managed)| (name.clone(), managed.clone()))
            .collect();
        let mut results: Vec<_> = stream::iter(snapshot)
            .map(|(name, managed)| async move { self.deliver(name, managed, message).await })
            .buffer_unordered(MAX_PARALLEL_SENDS)
            .collect()
            .await;
        results.sort_by(|a, b| a.name.cmp(&b.name));
        results
    }

    pub(crate) async fn test_send(
        &self,
        name: &ChannelName,
    ) -> Result<AlarmDelivery, AlarmManagerError> {
        let service = self
            .inner
            .services
            .lock()
            .await
            .get(name)
            .cloned()
            .ok_or(AlarmManagerError::UnknownId)?;
        Ok(self
            .deliver(name.clone(), service, &AlarmMessage::test())
            .await)
    }

    pub(crate) async fn test_all(&self) -> Vec<AlarmDelivery> {
        self.dispatch(&AlarmMessage::test(), AlarmTargets::AllEnabled)
            .await
    }

    pub(crate) fn recent_failures(&self) -> Vec<AlarmDelivery> {
        self.inner
            .failures
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .iter()
            .cloned()
            .collect()
    }

    async fn deliver(
        &self,
        name: ChannelName,
        snapshot: ManagedService,
        message: &AlarmMessage,
    ) -> AlarmDelivery {
        let first = self.attempt(&name, &snapshot, message).await;
        let outcome = if first == DeliveryOutcome::Failed(AlarmSendError::Transient) {
            time::sleep(RETRY_DELAY).await;
            self.attempt(&name, &snapshot, message).await
        } else {
            first
        };
        let delivery = AlarmDelivery { name, outcome };
        if let DeliveryOutcome::Failed(error) = outcome {
            let mut failures = self
                .inner
                .failures
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if failures.len() == MAX_FAILURES {
                failures.pop_front();
            }
            failures.push_back(delivery.clone());
            drop(failures);
            if let Some(sink) = &self.inner.diagnostics {
                let _ = sink.try_send(format!(
                    "alarm high-priority delivery-failed name={} class={error:?}",
                    delivery.name.as_str()
                ));
            } else {
                sfo_log::error!(target: "skv_server", "High-priority alarm delivery failed: {error:?}");
            }
        }
        delivery
    }

    async fn attempt(
        &self,
        name: &ChannelName,
        snapshot: &ManagedService,
        message: &AlarmMessage,
    ) -> DeliveryOutcome {
        let mut send = snapshot.service.send(message);
        let first_poll = {
            let services = self.inner.services.lock().await;
            if !services.get(name).is_some_and(|current| {
                current.state == AlarmState::Enabled
                    && Arc::ptr_eq(&current.generation, &snapshot.generation)
            }) {
                return DeliveryOutcome::SkippedPaused;
            }
            // The first poll and lifecycle changes share this gate. No lock is held
            // while waiting for an already started network attempt to complete.
            poll_fn(|cx| Poll::Ready(send.as_mut().poll(cx))).await
        };
        let result = match first_poll {
            Poll::Ready(result) => result,
            Poll::Pending => time::timeout(ATTEMPT_TIMEOUT, send)
                .await
                .unwrap_or(Err(AlarmSendError::Timeout)),
        };
        match result {
            Ok(()) => DeliveryOutcome::Sent,
            Err(error) => DeliveryOutcome::Failed(error),
        }
    }
}
