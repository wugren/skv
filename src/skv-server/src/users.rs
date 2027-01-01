//! Personal storage and revocation boundary shared by HTTP, TLS and the Agent.
use crate::{
    agent_api::AgentService,
    client_credentials::{AkId, CredentialState},
    key_management::{KdfParams, VaultSession},
    migration::{Layout, check_username, mark},
    storage::ServiceStorage,
};
use http::StatusCode;
use skv_server::account::{AdminAuthenticator, AppRuntime};
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    sync::{
        Arc, OnceLock, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::sync::{Mutex, OwnedRwLockReadGuard, OwnedSemaphorePermit, RwLock, Semaphore};

const DOWN: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
type Result<T> = std::result::Result<T, StatusCode>;

pub(crate) struct User {
    pub storage: Arc<ServiceStorage>,
    pub vault: Arc<VaultSession>,
    pub agent: Arc<AgentService>,
    home: Option<PathBuf>,
    gate: Arc<RwLock<()>>,
    draining: AtomicBool,
    revoking: AtomicBool,
    capacity: Arc<Semaphore>,
    index_lock: Mutex<()>,
}
impl User {
    fn new(
        storage: Arc<ServiceStorage>,
        vault: Arc<VaultSession>,
        home: Option<PathBuf>,
    ) -> Arc<Self> {
        let agent = AgentService::new(storage.clone(), vault.clone());
        Arc::new(Self {
            storage,
            vault,
            agent,
            home,
            gate: Default::default(),
            draining: AtomicBool::new(false),
            revoking: AtomicBool::new(false),
            capacity: Arc::new(Semaphore::new(16)),
            index_lock: Mutex::new(()),
        })
    }

    async fn drain(self: Arc<Self>, revoke: bool) -> Result<()> {
        let _exclusive = self.gate.write().await;
        self.vault.lock();
        if revoke {
            self.agent.invalidate()?;
            let manager = self.storage.credentials().await.map_err(|_| DOWN)?;
            for cred in manager.list(None).await.map_err(|_| DOWN)? {
                if cred.state == CredentialState::Active {
                    manager.disable(cred.ak_id).await.map_err(|_| DOWN)?;
                }
            }
            if let Some(home) = &self.home {
                std::fs::remove_file(home.join("revoking")).map_err(|_| DOWN)?;
            }
        }
        // An ordinary lock may have raced with a platform revocation.
        if revoke {
            self.revoking.store(false, Ordering::Release);
        }
        self.draining.store(false, Ordering::Release);
        Ok(())
    }
}

pub(crate) struct Access {
    name: String,
    pub user: Arc<User>,
    _gate: OwnedRwLockReadGuard<()>,
    _global: OwnedSemaphorePermit,
    _local: OwnedSemaphorePermit,
}

impl Access {
    pub fn valid(&self) -> bool {
        !self.user.draining.load(Ordering::Acquire) && !self.user.revoking.load(Ordering::Acquire)
    }
}

pub(crate) struct Users {
    layout: Option<Layout>,
    kdf: KdfParams,
    local: HashSet<String>,
    app: Option<Arc<AppRuntime>>,
    users: RwLock<HashMap<String, Arc<User>>>,
    init: Mutex<()>,
    index: RwLock<HashMap<AkId, HashSet<String>>>,
    pub auth: OnceLock<Weak<AdminAuthenticator>>,
    limit: Arc<Semaphore>,
    pub kdf_slots: Semaphore,
}

impl Users {
    fn empty(
        layout: Option<Layout>,
        kdf: KdfParams,
        names: Vec<String>,
        app: Option<Arc<AppRuntime>>,
    ) -> Self {
        Self {
            layout,
            kdf,
            local: names.into_iter().collect(),
            app,
            users: Default::default(),
            init: Default::default(),
            index: Default::default(),
            auth: Default::default(),
            limit: Arc::new(Semaphore::new(64)),
            kdf_slots: Semaphore::new(2),
        }
    }

    #[cfg(test)]
    pub fn single(storage: Arc<ServiceStorage>, vault: Arc<VaultSession>) -> Arc<Self> {
        let mut users = Self::empty(None, KdfParams::default(), vec!["admin".into()], None);
        users
            .users
            .get_mut()
            .insert("admin".into(), User::new(storage, vault, None));
        Arc::new(users)
    }

    pub async fn open(
        layout: Layout,
        kdf: KdfParams,
        names: Vec<String>,
        app: Option<Arc<AppRuntime>>,
    ) -> std::result::Result<Arc<Self>, &'static str> {
        let registered = layout.registered()?;
        let users = Arc::new(Self::empty(Some(layout), kdf, names, app));
        for name in registered {
            match users.load(&name, false).await {
                Ok(user) if users.app.is_none() && !users.local.contains(&name) => {
                    users
                        .revoke(&name, user)
                        .await
                        .map_err(|_| "failed to disable removed user")?;
                }
                Err(_) => crate::storage::report_storage_error("personal storage unavailable"),
                _ => {}
            }
        }
        Ok(users)
    }

    async fn load(&self, name: &str, login: bool) -> Result<Arc<User>> {
        if let Some(user) = self.users.read().await.get(name).cloned() {
            if let Some(home) = &user.home {
                if !home
                    .join("service.sqlite3")
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_file() && m.len() > 0)
                {
                    return Err(DOWN);
                }
            }
            return Ok(user);
        }
        let layout = self.layout.as_ref().ok_or(DOWN)?;
        let _init = self.init.lock().await;
        if let Some(user) = self.users.read().await.get(name).cloned() {
            return Ok(user);
        }
        check_username(name).map_err(|_| DOWN)?;
        let home = layout.home(name);
        if !login && !home.is_dir() {
            return Err(DOWN);
        }
        layout.provision(name).await.map_err(|_| DOWN)?;
        let storage = Arc::new(ServiceStorage::existing(&home.join("service.sqlite3")));
        storage.initialize().await.map_err(|_| DOWN)?;
        let vault = Arc::new(VaultSession::new(home.join("vault/vault.skv"), self.kdf));
        let user = User::new(storage, vault, Some(home.clone()));
        if home.join("revoking").try_exists().map_err(|_| DOWN)? {
            user.clone().drain(true).await?;
        }
        self.reindex(name, &user).await?;
        self.users.write().await.insert(name.into(), user.clone());
        Ok(user)
    }

    pub async fn reindex(&self, name: &str, user: &User) -> Result<()> {
        if self.layout.is_none() {
            return Ok(());
        }
        let _update = user.index_lock.lock().await;
        let rows = user
            .storage
            .credentials()
            .await
            .map_err(|_| DOWN)?
            .list(None)
            .await
            .map_err(|_| DOWN)?;
        let mut index = self.index.write().await;
        index.retain(|_, owners| {
            owners.remove(name);
            !owners.is_empty()
        });
        let mut conflict = false;
        for row in rows {
            let owners = index.entry(row.ak_id).or_default();
            owners.insert(name.to_owned());
            conflict |= owners.len() != 1;
        }
        if conflict { Err(DOWN) } else { Ok(()) }
    }

    fn begin_revoke(
        &self,
        name: &str,
        user: Arc<User>,
    ) -> Result<Option<tokio::task::JoinHandle<Result<()>>>> {
        if user.revoking.swap(true, Ordering::AcqRel) {
            return Ok(None);
        }
        if let Some(auth) = self.auth.get().and_then(Weak::upgrade) {
            auth.invalidate_app_user(name)
        }
        if let Some(home) = &user.home {
            mark(&home.join("revoking"), b"pending").map_err(|_| DOWN)?
        }
        Ok(Some(tokio::spawn(user.drain(true))))
    }

    async fn revoke(&self, name: &str, user: Arc<User>) -> Result<()> {
        if let Some(task) = self.begin_revoke(name, user)? {
            tokio::time::timeout(Duration::from_secs(5), task)
                .await
                .map_err(|_| DOWN)?
                .map_err(|_| DOWN)??;
        }
        Ok(())
    }

    pub async fn denied(&self, name: &str) -> Result<()> {
        let user = self.users.read().await.get(name).cloned();
        if let Some(user) = user {
            self.revoke(name, user).await?;
        }
        Ok(())
    }

    // Caller holds a read lease. Never wait on the corresponding writer here.
    pub async fn recheck(&self, access: &Access) -> Result<()> {
        if let Some(app) = &self.app {
            if !app.available(&access.name).await.map_err(|_| DOWN)? {
                self.begin_revoke(&access.name, access.user.clone())?;
                return Err(StatusCode::FORBIDDEN);
            }
        }
        if !access.valid() {
            return Err(StatusCode::LOCKED);
        }
        Ok(())
    }

    async fn authorize(&self, name: &str) -> Result<()> {
        let allowed = match &self.app {
            Some(app) => app.available(name).await.map_err(|_| DOWN)?,
            None => self.local.contains(name),
        };
        if !allowed {
            self.denied(name).await?;
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(())
    }

    pub async fn app_login(&self, name: &str, did: &str) -> Result<Arc<User>> {
        let layout = self.layout.as_ref().ok_or(DOWN)?;
        if layout.bind_principal(name, did).is_err() {
            self.denied(name).await?;
            return Err(StatusCode::FORBIDDEN);
        }
        // The SSO exchange has already verified the current application permission.
        self.ready(name).await
    }

    pub async fn login(&self, name: &str) -> Result<Arc<User>> {
        self.authorize(name).await?;
        self.ready(name).await
    }

    async fn ready(&self, name: &str) -> Result<Arc<User>> {
        let user = self.load(name, true).await?;
        if user.revoking.load(Ordering::Acquire) {
            return Err(DOWN);
        }
        Ok(user)
    }

    pub async fn access(&self, name: &str) -> Result<Access> {
        let global = self.limit.clone().try_acquire_owned().map_err(|_| DOWN)?;
        self.authorize(name).await?;
        let user = self.load(name, false).await?;
        if user.draining.load(Ordering::Acquire) || user.revoking.load(Ordering::Acquire) {
            return Err(StatusCode::LOCKED);
        }
        let gate = user
            .gate
            .clone()
            .try_read_owned()
            .map_err(|_| StatusCode::LOCKED)?;
        let local = user
            .capacity
            .clone()
            .try_acquire_owned()
            .map_err(|_| StatusCode::TOO_MANY_REQUESTS)?;
        Ok(Access {
            name: name.to_owned(),
            user,
            _gate: gate,
            _local: local,
            _global: global,
        })
    }

    pub async fn agent(&self, id: Option<AkId>) -> Result<Access> {
        let name = if self.layout.is_none() {
            "admin".to_owned()
        } else {
            let index = self.index.read().await;
            index
                .get(&id.ok_or(StatusCode::UNAUTHORIZED)?)
                .filter(|s| s.len() == 1)
                .and_then(|s| s.iter().next())
                .cloned()
                .ok_or(StatusCode::UNAUTHORIZED)?
        };
        self.access(&name).await
    }

    pub async fn lock(&self, name: &str) -> Result<()> {
        self.authorize(name).await?;
        let user = self.load(name, false).await?;
        if user.draining.swap(true, Ordering::AcqRel) {
            return Err(StatusCode::ACCEPTED);
        }
        let task = tokio::spawn(user.drain(false));
        tokio::time::timeout(Duration::from_secs(5), task)
            .await
            .map_err(|_| StatusCode::ACCEPTED)?
            .map_err(|_| DOWN)?
    }
}
