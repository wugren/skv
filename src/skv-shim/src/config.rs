use std::env;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use url::Url;
use zeroize::Zeroizing;

const MAX_CONFIG_BYTES: usize = 64 * 1024;
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 5_000;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 15_000;
const MAX_TIMEOUT_MS: u64 = 3_600_000;

#[derive(Debug)]
pub(crate) struct ConfigError(pub(crate) String);

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

pub(crate) struct ShimConfig {
    pub server_url: Url,
    pub auth_key: Zeroizing<String>,
    pub socket_path: Option<PathBuf>,
    pub connect_timeout_ms: u64,
    pub request_timeout_ms: u64,
}

impl fmt::Debug for ShimConfig {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.debug_struct("ShimConfig")
            .field("server_url", &self.server_url.as_str())
            .field("auth_key", &"[REDACTED]")
            .field("socket_path", &self.socket_path)
            .field("connect_timeout_ms", &self.connect_timeout_ms)
            .field("request_timeout_ms", &self.request_timeout_ms)
            .finish()
    }
}

pub(crate) fn resolve_path(explicit: Option<&Path>) -> Result<PathBuf, ConfigError> {
    match explicit {
        Some(path) => Ok(path.to_path_buf()),
        None => default_config_path(),
    }
}

pub(crate) fn load_from(path: &Path) -> Result<ShimConfig, ConfigError> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|_| ConfigError::new("configuration file could not be read"))?;
    if !metadata.file_type().is_file() {
        return Err(ConfigError::new(
            "configuration path is not a regular file",
        ));
    }
    check_file_permissions(path, &metadata)?;
    check_parent_permissions(path)?;
    let mut file = File::open(path).map_err(|_| ConfigError::new("configuration file could not be read"))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CONFIG_BYTES + 1));
    file.by_ref()
        .take((MAX_CONFIG_BYTES + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ConfigError::new("configuration file could not be read"))?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err(ConfigError::new("configuration file exceeds 64 KiB"));
    }
    parse(&bytes)
}

pub(crate) fn parse(bytes: &[u8]) -> Result<ShimConfig, ConfigError> {
    let options = serde_saphyr::options! { with_snippet: false };
    let value: Value = serde_saphyr::from_slice_with_options(bytes, options)
        .map_err(|_| ConfigError::new("configuration file is not valid YAML"))?;
    let map = value
        .as_object()
        .ok_or_else(|| ConfigError::new("configuration must be a YAML mapping"))?;
    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "server_url" | "auth_key" | "socket_path" | "connect_timeout_ms" | "request_timeout_ms"
        ) {
            return Err(ConfigError::new(format!(
                "unknown configuration field: {key}"
            )));
        }
    }
    let server_url = parse_server_url(required_string(map, "server_url")?)?;
    let auth_key = Zeroizing::new(required_string(map, "auth_key")?.to_owned());
    validate_auth_key(&auth_key)?;
    let socket_path = match map.get("socket_path") {
        None => None,
        Some(value) => {
            let text = value
                .as_str()
                .ok_or_else(|| ConfigError::new("socket_path must be a string"))?;
            if text.is_empty() || text.contains('\0') {
                return Err(ConfigError::new("socket_path must not be empty"));
            }
            Some(PathBuf::from(text))
        }
    };
    let connect_timeout_ms = optional_timeout(map, "connect_timeout_ms", DEFAULT_CONNECT_TIMEOUT_MS)?;
    let request_timeout_ms = optional_timeout(map, "request_timeout_ms", DEFAULT_REQUEST_TIMEOUT_MS)?;
    Ok(ShimConfig {
        server_url,
        auth_key,
        socket_path,
        connect_timeout_ms,
        request_timeout_ms,
    })
}

fn required_string<'a>(map: &'a Map<String, Value>, field: &str) -> Result<&'a str, ConfigError> {
    let value = map
        .get(field)
        .ok_or_else(|| ConfigError::new(format!("{field} is required")))?;
    value
        .as_str()
        .ok_or_else(|| ConfigError::new(format!("{field} must be a string")))
}

fn optional_timeout(
    map: &Map<String, Value>,
    field: &str,
    default: u64,
) -> Result<u64, ConfigError> {
    match map.get(field) {
        None => Ok(default),
        Some(value) => {
            let parsed = value
                .as_u64()
                .ok_or_else(|| ConfigError::new(format!("{field} must be a positive integer")))?;
            if parsed == 0 || parsed > MAX_TIMEOUT_MS {
                return Err(ConfigError::new(format!(
                    "{field} must be between 1 and {MAX_TIMEOUT_MS}"
                )));
            }
            Ok(parsed)
        }
    }
}

fn parse_server_url(text: &str) -> Result<Url, ConfigError> {
    if text.is_empty() {
        return Err(ConfigError::new("server_url must not be empty"));
    }
    let url = Url::parse(text).map_err(|_| ConfigError::new("server_url is not a valid URL"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::new(
            "server_url must not include credentials",
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::new(
            "server_url must not include a query or fragment",
        ));
    }
    let host = url
        .host_str()
        .filter(|host| !host.is_empty())
        .ok_or_else(|| ConfigError::new("server_url must include a host"))?;
    let loopback = matches!(
        host.to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1" | "[::1]"
    );
    match url.scheme() {
        "https" => Ok(url),
        "http" if loopback => Ok(url),
        "http" => Err(ConfigError::new(
            "server_url must use https; plain http is only allowed for loopback",
        )),
        _ => Err(ConfigError::new("server_url scheme is not supported")),
    }
}

fn validate_auth_key(text: &str) -> Result<(), ConfigError> {
    if text.is_empty() {
        return Err(ConfigError::new("auth_key must not be empty"));
    }
    if text.starts_with("Bearer ") || text.starts_with("bearer ") {
        return Err(ConfigError::new(
            "auth_key must be the raw client token without the Bearer prefix",
        ));
    }
    if text
        .chars()
        .any(|ch| ch.is_whitespace() || ch.is_control())
    {
        return Err(ConfigError::new(
            "auth_key must not contain whitespace or control characters",
        ));
    }
    let rest = text
        .strip_prefix("skv_ak_")
        .ok_or_else(|| ConfigError::new("auth_key has an invalid format"))?;
    let (id, secret) = rest
        .split_once('_')
        .ok_or_else(|| ConfigError::new("auth_key has an invalid format"))?;
    if id.len() != 32
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ConfigError::new("auth_key has an invalid format"));
    }
    let bytes = secret.as_bytes();
    if bytes.len() != 52
        || !bytes
            .iter()
            .all(|&byte| byte.is_ascii_uppercase() || (b'2'..=b'7').contains(&byte))
        || !matches!(bytes[51], b'A' | b'Q')
    {
        return Err(ConfigError::new("auth_key has an invalid format"));
    }
    Ok(())
}

pub(crate) fn default_config_path() -> Result<PathBuf, ConfigError> {
    #[cfg(windows)]
    {
        let appdata = env::var_os("APPDATA");
        return windows_config_path(appdata.as_deref());
    }
    #[cfg(target_os = "linux")]
    {
        let xdg = env::var_os("XDG_CONFIG_HOME");
        let home = env::var_os("HOME");
        return linux_config_path(xdg.as_deref(), home.as_deref());
    }
    #[cfg(target_os = "macos")]
    {
        let home = env::var_os("HOME");
        return macos_config_path(home.as_deref());
    }
    #[allow(unreachable_code)]
    Err(ConfigError::new("no default configuration path on this platform"))
}

#[cfg(windows)]
fn windows_config_path(appdata: Option<&OsStr>) -> Result<PathBuf, ConfigError> {
    let appdata = appdata
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ConfigError::new("APPDATA is not set"))?;
    Ok(PathBuf::from(appdata).join("skv-shim").join("config.yaml"))
}

#[cfg(target_os = "linux")]
fn linux_config_path(xdg: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf, ConfigError> {
    if let Some(xdg) = xdg.filter(|value| !value.is_empty()) {
        let path = PathBuf::from(xdg);
        if path.is_absolute() {
            return Ok(path.join("skv-shim").join("config.yaml"));
        }
    }
    let home = home
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ConfigError::new("HOME is not set"))?;
    Ok(PathBuf::from(home)
        .join(".config")
        .join("skv-shim")
        .join("config.yaml"))
}

#[cfg(target_os = "macos")]
fn macos_config_path(home: Option<&OsStr>) -> Result<PathBuf, ConfigError> {
    let home = home
        .filter(|value| !value.is_empty())
        .ok_or_else(|| ConfigError::new("HOME is not set"))?;
    Ok(PathBuf::from(home)
        .join("Library")
        .join("Application Support")
        .join("skv-shim")
        .join("config.yaml"))
}

#[cfg(unix)]
fn check_file_permissions(
    _path: &Path,
    metadata: &fs::Metadata,
) -> Result<(), ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid {
        return Err(ConfigError::new(
            "configuration file must be owned by the current user",
        ));
    }
    let mode = metadata.mode() & 0o777;
    if mode != 0o600 && mode != 0o400 {
        return Err(ConfigError::new(
            "configuration file permissions must be 0600 or 0400",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_parent_permissions(path: &Path) -> Result<(), ConfigError> {
    use std::os::unix::fs::MetadataExt;
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs::symlink_metadata(parent)
        .map_err(|_| ConfigError::new("configuration directory could not be inspected"))?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err(ConfigError::new(
            "configuration directory must be a real directory",
        ));
    }
    let uid = unsafe { libc::geteuid() };
    if metadata.uid() != uid {
        return Err(ConfigError::new(
            "configuration directory must be owned by the current user",
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(ConfigError::new(
            "configuration directory must not be writable by other users",
        ));
    }
    Ok(())
}

#[cfg(windows)]
fn check_file_permissions(path: &Path, _metadata: &fs::Metadata) -> Result<(), ConfigError> {
    crate::win::verify_private_file(path).map_err(ConfigError::new)
}

#[cfg(windows)]
fn check_parent_permissions(path: &Path) -> Result<(), ConfigError> {
    crate::win::verify_private_directory_parent(path).map_err(ConfigError::new)
}
