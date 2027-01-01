//! One writer owns the instance. Publish a complete personal directory by rename.
//! Never move the legacy input: a failed copy can be retried from the same snapshot.
use crate::{
    key_management::storage::{private_dir, snapshot},
    storage::ServiceStorage,
};
use skv_server::account::{b64url_encode, sha256};
use sqlx::{
    Connection,
    sqlite::{SqliteConnectOptions, SqliteConnection},
};
use std::{
    fs::{self, File},
    io::{self, Write},
    path::{Path, PathBuf},
};

type Result<T> = std::result::Result<T, &'static str>;
const BAD: &str = "personal data missing, conflicting or unavailable";
const DB: &str = "service.sqlite3";

pub(crate) struct Layout {
    pub root: PathBuf,
    legacy: PathBuf,
    vault: PathBuf,
    owner: Option<String>,
    legacy_actor: Option<String>,
    _lock: File,
}

// Keep the exact account name. Dot-prefixed entries belong to Layout itself.
pub(crate) fn check_username(name: &str) -> Result<()> {
    let stem = name.split('.').next().unwrap_or_default().trim_end().to_ascii_uppercase();
    let port = stem.strip_prefix("COM").or_else(|| stem.strip_prefix("LPT"));
    if name.is_empty()
        || name.len() > 128
        || name.trim() != name
        || name.starts_with('.')
        || name.ends_with('.')
        || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || port.is_some_and(|n| matches!(n.as_bytes(), [b'0'..=b'9']) || matches!(n, "¹" | "²" | "³"))
        || name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
    {
        return Err("invalid user directory name");
    }
    Ok(())
}

fn present(path: &Path) -> Result<bool> {
    match path.symlink_metadata() {
        Ok(m) if m.is_file() => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        _ => Err(BAD),
    }
}

pub(crate) fn mark(path: &Path, bytes: &[u8]) -> Result<()> {
    if present(path)? {
        return (fs::read(path).map_err(|_| BAD)? == bytes)
            .then_some(())
            .ok_or(BAD);
    }
    let mut file = File::create_new(path).map_err(|_| BAD)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| BAD)
}

impl Layout {
    pub fn open(
        legacy: PathBuf,
        vault: PathBuf,
        app: Option<&skv_server::account::AppRuntime>,
        names: &[String],
    ) -> Result<Self> {
        for name in names {
            check_username(name)?;
        }
        let (root, namespace) = if let Some(a) = app {
            check_username(&a.owner)?;
            let id = format!("users-v1:app:{}#{}", a.zone_id(), a.instance_id);
            (a.data_dir.join("users"), id.into_bytes())
        } else {
            // Configurations sharing a parent must never adopt each other's users.
            let mut id = b"users-v1:local:".to_vec();
            id.extend_from_slice(legacy.file_name().ok_or(BAD)?.as_encoded_bytes());
            (legacy.with_file_name("users"), id)
        };
        private_dir(&root).map_err(|_| BAD)?;
        let file = root.join(".writer");
        present(&file)?;
        let lock = File::options()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(file)
            .map_err(|_| BAD)?;
        lock.try_lock()
            .map_err(|_| "personal data directory is busy")?;
        let instance = root.join(".instance");
        if !present(&instance)? {
            for entry in fs::read_dir(&root).map_err(|_| BAD)? {
                if entry.map_err(|_| BAD)?.file_name() != ".writer" {
                    return Err(BAD);
                }
            }
        }
        mark(&instance, &namespace)
            .map_err(|_| "users directory belongs to another instance or layout")?;
        let owner_file = root.join(".legacy-owner");
        let old = present(&legacy)?;
        let old_vault = present(&vault)?;
        let owner = if present(&owner_file)? {
            let user = fs::read_to_string(&owner_file).map_err(|_| BAD)?;
            if app.is_some_and(|a| a.owner != user) {
                return Err(BAD);
            }
            Some(user)
        } else if old || old_vault {
            if !old {
                return Err(BAD);
            }
            let user = match app {
                Some(a) => a.owner.clone(),
                None if names.len() == 1 => names[0].clone(),
                None => {
                    return Err("upgrade the single account before configuring multiple accounts");
                }
            };
            mark(&owner_file, user.as_bytes())?;
            Some(user)
        } else {
            None
        };
        Ok(Self {
            root,
            legacy,
            vault,
            owner,
            legacy_actor: app.map(|a| format!("admin:buckyos:{}:{}", a.zone_host, a.instance_id)),
            _lock: lock,
        })
    }

    /// Only for account names that have passed check_username.
    pub fn home(&self, user: &str) -> PathBuf {
        debug_assert!(check_username(user).is_ok());
        self.root.join(user)
    }

    pub fn bind_principal(&self, name: &str, did: &str) -> Result<()> {
        check_username(name)?;
        let path = self.root.join(format!(".principal-{name}"));
        mark(&path, b64url_encode(&sha256(did.as_bytes())).as_bytes())
    }

    pub fn registered(&self) -> Result<Vec<String>> {
        let mut users = Vec::new();
        for entry in fs::read_dir(&self.root).map_err(|_| BAD)? {
            let path = entry.map_err(|_| BAD)?.path();
            if path.file_name().unwrap().to_string_lossy().starts_with('.') {
                continue;
            }
            if !path.symlink_metadata().is_ok_and(|m| m.is_dir()) {
                return Err(BAD);
            }
            if !present(&path.join("identity"))? {
                return Err(BAD);
            }
            let user = fs::read_to_string(path.join("identity")).map_err(|_| BAD)?;
            check_username(&user)?;
            if self.home(&user) != path {
                return Err(BAD);
            }
            users.push(user);
        }
        Ok(users)
    }

    pub async fn provision(&self, user: &str) -> Result<()> {
        check_username(user)?;
        let home = self.home(user);
        let marker = self.root.join(format!(".registered-{user}"));
        let legacy = self.owner.as_deref() == Some(user);
        let exists = match home.symlink_metadata() {
            Ok(meta) if meta.is_dir() => true,
            Err(e) if e.kind() == io::ErrorKind::NotFound => false,
            _ => return Err(BAD),
        };
        if exists {
            if !present(&home.join("identity"))?
                || fs::read_to_string(home.join("identity")).map_err(|_| BAD)? != user
                || !present(&home.join(DB))?
                || fs::metadata(home.join(DB)).map_err(|_| BAD)?.len() == 0
            {
                return Err(BAD);
            }
            if legacy
                && (!present(&home.join("upgraded"))?
                    || fs::read(home.join("upgraded")).map_err(|_| BAD)? != user.as_bytes())
            {
                return Err(BAD);
            }
            return mark(&marker, user.as_bytes());
        }
        if present(&marker)? {
            return Err(BAD);
        }
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| BAD)?;
        let stage = self
            .root
            .join(format!(".preparing-{}", b64url_encode(&random)));
        private_dir(&stage).map_err(|_| BAD)?;
        let dest = stage.join(DB);
        if legacy {
            if !present(&self.legacy)? {
                return Err(BAD);
            }
            for suffix in ["-wal", "-shm", "-journal"] {
                let mut name = self.legacy.as_os_str().to_owned();
                name.push(suffix);
                present(Path::new(&name))?;
            }
            let options = SqliteConnectOptions::new()
                .filename(&self.legacy)
                .read_only(true);
            let mut source = SqliteConnection::connect_with(&options)
                .await
                .map_err(|_| BAD)?;
            crate::client_credentials::validate_snapshot(&mut source)
                .await
                .map_err(|_| BAD)?;
            // Older App deployments stored the instance in their audit actor.
            // Never adopt a database carrying evidence of a different installation.
            let audit: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM sqlite_schema WHERE type='table' AND name='skv_audit_events'",
            )
            .fetch_one(&mut source)
            .await
            .map_err(|_| BAD)?;
            if audit != 0 {
                let conflict: i64 = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM skv_audit_events WHERE actor GLOB 'admin:buckyos:*' AND actor <> ?)"
                ).bind(self.legacy_actor.as_deref().unwrap_or("")).fetch_one(&mut source).await.map_err(|_| BAD)?;
                if conflict != 0 {
                    return Err(BAD);
                }
            }
            sqlx::query("VACUUM INTO ?")
                .bind(dest.to_str().ok_or(BAD)?)
                .execute(&mut source)
                .await
                .map_err(|_| BAD)?;
            source.close().await.map_err(|_| BAD)?;
            let dir = self.vault.parent().ok_or(BAD)?;
            let has_vault = present(&self.vault)?;
            let guard = present(&dir.join("vault.guard"))?;
            let intent = present(&dir.join("vault.txn"))?;
            if has_vault || guard || intent {
                snapshot(&self.vault, &stage.join("vault/vault.skv")).map_err(|_| BAD)?;
            } else if present(&dir.join("vault.lock"))? {
                return Err(BAD);
            }
            mark(&stage.join("upgraded"), user.as_bytes())?;
        }
        let db = ServiceStorage::new(&dest);
        let result = db.initialize().await;
        if result.is_ok() {
            db.credentials().await.map_err(|_| BAD)?;
        }
        db.pool.close().await;
        result?;
        mark(&stage.join("identity"), user.as_bytes())?;
        fs::rename(&stage, &home).map_err(|_| BAD)?;
        #[cfg(unix)]
        File::open(&self.root)
            .and_then(|d| d.sync_all())
            .map_err(|_| BAD)?;
        mark(&marker, user.as_bytes())
    }
}
