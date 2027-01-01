use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{CommandFactory, Parser};
use serde::Deserialize;
use skv_server::{HttpServerConfig, HyperHttpServer, account};
use zeroize::Zeroizing;

use crate::key_management::KdfParams;
mod migration;
mod users;

// Client credential management is always enabled and uses a domain-separated SHA-256 digest.
#[allow(dead_code, unused_imports)]
mod client_credentials;
#[allow(dead_code, unused_imports)]
mod alarm;
mod admin_api;
mod agent_api;
mod audit;
mod console;
mod notification;
mod transport_http;
#[cfg(test)]
mod config_tests;
mod key_management;
#[allow(dead_code)]
mod logging;
mod runtime_log;
mod storage;

#[derive(Parser)]
#[command(
    name = "skv-server",
    version,
    about = "Local signing service and management console for SKV"
)]
struct Cli {
    /// Standalone YAML or JSON configuration. Omit only in a BuckyOS App instance.
    #[arg(long, value_name = "yaml-or-json-file")]
    config: Option<PathBuf>,
}

fn parse_cli() -> Cli {
    match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            if !error.use_stderr() {
                error.exit();
            }
            let rendered = error.render().to_string();
            let _ = error.print();
            if !rendered.contains("Usage:") {
                let _ = writeln!(
                    io::stderr().lock(),
                    "\n{}",
                    Cli::command().render_usage()
                );
            }
            std::process::exit(error.exit_code());
        }
    }
}

fn main() -> ExitCode {
    let cli = parse_cli();
    let mut logging = false;
    let result = {
        if let Err(error) = runtime_log::init() {
            let _ = writeln!(io::stderr().lock(), "skv-server: {error}");
        } else {
            logging = true;
            sfo_log::info!("Starting skv-server {}", env!("CARGO_PKG_VERSION"));
        }
        launch(cli.config.as_deref())
    };

    let exit = match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) if logging => {
            sfo_log::error!("{error}");
            ExitCode::FAILURE
        }
        Err(error) => {
            let _ = writeln!(io::stderr().lock(), "{}: {error}", env!("CARGO_PKG_NAME"));
            ExitCode::FAILURE
        }
    };
    if logging {
        log::logger().flush();
    }
    exit
}

const MAX_CONFIG_BYTES: usize = 64 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerConfig {
    account: Option<account::AdminAccountConfig>,
    login_rate_limit: LoginRateLimits,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    vault: Option<VaultConfig>,
    // Preserve the positional JSON configuration accepted by previous releases.
    #[serde(default)]
    accounts: Option<Vec<account::AdminAccountConfig>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultConfig {
    path: Option<PathBuf>,
    #[serde(default)]
    kdf: VaultKdfConfig,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultKdfConfig {
    #[serde(default = "default_kdf_memory_mib")]
    memory_mib: u32,
}

impl Default for VaultKdfConfig {
    fn default() -> Self {
        Self { memory_mib: default_kdf_memory_mib() }
    }
}

fn default_kdf_memory_mib() -> u32 {
    62
}

fn configured_kdf(vault: Option<&VaultConfig>) -> Result<KdfParams, &'static str> {
    let memory_mib = vault.map_or_else(default_kdf_memory_mib, |vault| vault.kdf.memory_mib);
    let memory_kib = memory_mib
        .checked_mul(1024)
        .ok_or("invalid server configuration")?;
    KdfParams::from_memory_kib(memory_kib).ok_or("invalid server configuration")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LoginRateLimits {
    window_seconds: u64,
    max_attempts: usize,
}

fn default_port() -> u16 {
    8080
}

fn load_config(path: &Path) -> Result<ServerConfig, &'static str> {
    let file = File::open(path).map_err(|_| "could not read server configuration")?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CONFIG_BYTES + 1));
    file.take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read server configuration")?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err("server configuration exceeds 64 KiB");
    }
    // Keep JSON semantics regardless of the filename, which also identifies the database.
    // Serde also accepts positional JSON arrays for structs. A YAML flow mapping
    // can begin with '{', so syntax errors still get a YAML parse attempt.
    if matches!(bytes.trim_ascii_start().first(), Some(b'{' | b'[')) {
        match serde_json::from_slice(&bytes) {
            Ok(config) => return Ok(config),
            Err(error) if error.is_data() => return Err("invalid server configuration"),
            Err(_) => {}
        }
    }
    let options = serde_saphyr::options! { with_snippet: false };
    serde_saphyr::from_slice_with_options(&bytes, options)
        .map_err(|_| "invalid server configuration")
}

fn validate_label(value: String) -> Result<Option<String>, &'static str> {
    let text = value.trim();
    if text.is_empty() {
        return Ok(None);
    }
    if text.len() > 64 || text.chars().any(char::is_control) {
        return Err("invalid server configuration");
    }
    Ok(Some(text.to_owned()))
}

enum Authentication {
    Local(account::AdminAccountConfig),
    App(Arc<account::AppRuntime>),
}

fn launch(config: Option<&Path>) -> Result<(), &'static str> {
    let app = account::AppRuntime::from_env().map_err(|_| "invalid BuckyOS environment")?;
    match (config, app) {
        (Some(path), None) => serve_from_config(path),
        (None, None) => Err("standalone mode requires --config"),
        (Some(_), Some(_)) => Err("BuckyOS mode cannot use a local --config"),
        (None, Some(app)) => {
            if !cfg!(feature = "buckyos-web") {
                return Err("BuckyOS mode requires an image built with the browser SDK");
            }
            let database = app.data_dir.join("config.yaml.sqlite3");
            // Vault creates its own owner-only directory on first save. A
            // platform mount point may have a different inherited ACL.
            let vault = app.data_dir.join("vault").join("vault.skv");
            let limits = account::AdminLoginRateLimitConfig::new(Duration::from_secs(60), 30)
                .map_err(|_| "invalid administrator login rate limit")?;
            serve(Deployment {
                authentication: Authentication::App(Arc::new(app)),
                limits, database, vault, kdf: configured_kdf(None)?,
                port: default_port(), environment: Some("BuckyOS".into()), region: None,
            })
        }
    }
}

struct Deployment {
    authentication: Authentication,
    limits: account::AdminLoginRateLimitConfig,
    database: PathBuf,
    vault: PathBuf,
    kdf: KdfParams,
    port: u16,
    environment: Option<String>,
    region: Option<String>,
}

fn serve_from_config(path: &Path) -> Result<(), &'static str> {
    let config = load_config(path)?;
    if config.port == 0 {
        return Err("server port must be nonzero");
    }
    let environment = config
        .environment
        .map(validate_label)
        .transpose()?
        .flatten();
    let region = config.region.map(validate_label).transpose()?.flatten();
    let kdf = configured_kdf(config.vault.as_ref())?;
    let limits = account::AdminLoginRateLimitConfig::new(
        Duration::from_secs(config.login_rate_limit.window_seconds),
        config.login_rate_limit.max_attempts,
    )
    .map_err(|_| "invalid administrator login rate limit")?;
    sfo_log::info!("Server configuration loaded");
    let vault = config
        .vault
        .and_then(|vault| vault.path)
        .unwrap_or_else(|| PathBuf::from("data").join("vault.skv"));
    if vault.file_name().and_then(|name| name.to_str()) != Some("vault.skv") {
        return Err("invalid server configuration");
    }
    let mut database = path.as_os_str().to_owned();
    database.push(".sqlite3");
    let accounts = match (config.account, config.accounts) {
        (Some(one), None) => vec![one],
        (None, Some(many)) => many,
        _ => return Err("invalid server configuration"),
    };
    let auth_config = account::AdminAccountConfig::named_accounts(accounts, path)
        .map_err(|_| "invalid server configuration")?;
    serve(Deployment {
        authentication: Authentication::Local(auth_config),
        limits,
        database: database.into(),
        vault,
        kdf,
        port: config.port,
        environment,
        region,
    })
}

fn check_app_files(dir: &Path) -> Result<(), &'static str> {
    const INVALID: &str = "invalid BuckyOS private storage";
    if !dir.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(INVALID);
    }
    let vault = dir.join("vault");
    match vault.symlink_metadata() {
        Ok(meta) if meta.is_dir() => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        _ => return Err(INVALID),
    }
    let storage_files = [
        "config.yaml.sqlite3",
        "config.yaml.sqlite3-wal",
        "config.yaml.sqlite3-shm",
        "config.yaml.sqlite3-journal",
        "admin-signing.der",
    ]
    .map(|name| dir.join(name));
    let vault_files =
        ["vault.skv", "vault.guard", "vault.lock", "vault.txn"].map(|name| vault.join(name));
    for file in storage_files.into_iter().chain(vault_files) {
        match file.symlink_metadata() {
            Ok(meta) if meta.is_file() => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(INVALID),
        }
    }
    Ok(())
}

fn serve(deployment: Deployment) -> Result<(), &'static str> {
    let Deployment {
        authentication,
        limits,
        database,
        vault,
        kdf,
        port,
        environment,
        region,
    } = deployment;
    let container = std::env::var_os("SKV_CONTAINER").as_deref() == Some(std::ffi::OsStr::new("1"));
    let ip = if container {
        std::net::Ipv4Addr::UNSPECIFIED
    } else {
        std::net::Ipv4Addr::LOCALHOST
    };
    let addr = std::net::SocketAddr::from((ip, port));
    let started_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "could not read system clock")?
        .as_millis();
    let runtime_info = admin_api::RuntimeInfo {
        version: env!("CARGO_PKG_VERSION"),
        environment,
        region,
        pid: std::process::id(),
        started_at_ms: i64::try_from(started_at_ms).map_err(|_| "could not read system clock")?,
        listener_address: addr.to_string(),
        signing_events_connected: false,
    };
    let mut server = HyperHttpServer::new(HttpServerConfig::new(&ip.to_string(), port));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not initialize server runtime")?;
    runtime.block_on(async move {
        if let Authentication::App(app) = &authentication {
            app.bootstrap()
                .await
                .map_err(|_| "could not authenticate BuckyOS App instance")?;
            check_app_files(&app.data_dir)?;
        }
        let (app, names) = match &authentication {
            Authentication::Local(config) => (
                None,
                config.usernames().map(str::to_owned).collect::<Vec<_>>(),
            ),
            Authentication::App(app) => (Some(app.clone()), vec![]),
        };
        let layout = migration::Layout::open(database, vault, app.as_deref(), &names)?;
        let users = users::Users::open(layout, kdf, names, app.clone()).await?;
        let (channel, pin) =
            admin_api::personal(&mut server, authentication, limits, users, runtime_info)
                .map_err(|_| "could not initialize administrator authentication")?;
        let _guard = if let Some(app) = &app {
            let guard = File::open(app.data_dir.join("admin-signing.der"))
                .map_err(|_| "could not open App private storage")?;
            guard
                .try_lock()
                .map_err(|_| "App storage is busy or cannot be locked")?;
            Some(guard)
        } else {
            None
        };
        console::register(&mut server, app.as_deref().map(|a| (a, pin)))?;
        sfo_log::info!("Personal vaults will unlock on demand");
        let result = match transport_http::run(server, addr, move |ws| {
            let channel = channel.clone();
            async move { channel.serve(ws).await }
        })
        .await
        {
            Ok(task) => task.await.map_err(|_| "HTTP server stopped"),
            Err(_) => Err("could not start HTTP server"),
        };
        result
    })
}
