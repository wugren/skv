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

use crate::key_management::{KdfParams, VaultSession};

// Client credential management is always enabled and uses a domain-separated SHA-256 digest.
#[allow(dead_code, unused_imports)]
mod client_credentials;
#[allow(dead_code, unused_imports)]
mod alarm;
mod admin_api;
mod agent_api;
mod audit;
mod console;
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
    about = "Local signing service and management console for skv-agent"
)]
struct Cli {
    /// Path to the server YAML or JSON configuration file
    #[arg(long, value_name = "yaml-or-json-file")]
    config: PathBuf,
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
        serve_from_config(&cli.config)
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
    account: account::AdminAccountConfig,
    login_rate_limit: LoginRateLimits,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    environment: Option<String>,
    #[serde(default)]
    region: Option<String>,
    #[serde(default)]
    vault: Option<VaultConfig>,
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

fn serve_from_config(path: &Path) -> Result<(), &'static str> {
    let config = load_config(path)?;
    if config.port == 0 {
        return Err("server port must be nonzero");
    }
    let environment = config.environment.map(validate_label).transpose()?.flatten();
    let region = config.region.map(validate_label).transpose()?.flatten();
    let kdf = configured_kdf(config.vault.as_ref())?;
    let started_at_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "could not read system clock")?
        .as_millis();
    let started_at_ms = i64::try_from(started_at_ms).map_err(|_| "could not read system clock")?;
    let runtime_info = admin_api::RuntimeInfo {
        version: env!("CARGO_PKG_VERSION"),
        environment,
        region,
        pid: std::process::id(),
        started_at_ms,
        listener_address: format!("127.0.0.1:{}", config.port),
        // This service currently opens the diagnostic store without a signing producer.
        signing_events_connected: false,
    };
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
    let vault = Arc::new(VaultSession::new(vault, kdf));
    sfo_log::info!("Key vault will unlock on demand");

    let mut server = HyperHttpServer::new(HttpServerConfig::new("127.0.0.1", config.port));
    let mut database = path.as_os_str().to_owned();
    database.push(".sqlite3");

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| "could not initialize server runtime")?;
    runtime.block_on(async move {
        let storage = Arc::new(storage::ServiceStorage::new(Path::new(&database)));
        let channel = admin_api::register(
            &mut server,
            config.account.with_config_path(path),
            limits,
            storage.clone(),
            vault,
            runtime_info,
        )
        .map_err(|_| "could not initialize administrator authentication")?;
        console::register(&mut server);
        sfo_log::info!("Administrator authentication and console registered");
        let retry = storage.start().await;
        let addr = ([127, 0, 0, 1], config.port).into();
        let result = match transport_http::run(server, addr, move |ws| {
            let channel = channel.clone();
            async move { channel.serve(ws).await }
        }).await {
            Ok(task) => task.await.map_err(|_| "HTTP server stopped"),
            Err(_) => Err("could not start HTTP server"),
        };
        if let Some(retry) = retry {
            retry.abort();
            let _ = retry.await;
        }
        storage.pool.close().await;
        result
    })
}
