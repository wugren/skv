use std::fmt;

#[derive(Debug)]
pub(crate) struct EndpointError(pub(crate) String);

impl EndpointError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

impl fmt::Display for EndpointError {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        out.write_str(&self.0)
    }
}

#[cfg(unix)]
mod unix {
    use std::env;
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    use tokio::net::{UnixListener, UnixStream};

    use super::EndpointError;
    use crate::config::ShimConfig;

    pub(crate) type PeerStream = UnixStream;

    pub(crate) struct BoundEndpoint {
        listener: UnixListener,
        path: PathBuf,
        identity: (u64, u64),
    }

    pub(crate) fn name(config: &ShimConfig) -> Result<String, EndpointError> {
        let path = match &config.socket_path {
            Some(path) => explicit_endpoint_path(path)?,
            None => default_endpoint_path_readonly(),
        };
        Ok(path.display().to_string())
    }

    fn default_endpoint_path_readonly() -> PathBuf {
        let uid = euid();
        if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR") {
            let base = PathBuf::from(xdg);
            if base.is_absolute() && validate_private_dir(&base, true).is_ok() {
                return base.join("skv-shim").join("agent.sock");
            }
        }
        env::temp_dir()
            .join(format!("skv-shim-{uid}"))
            .join("agent.sock")
    }

    fn euid() -> u32 {
        unsafe { libc::geteuid() }
    }

    fn validate_private_dir(path: &Path, strict: bool) -> Result<(), EndpointError> {
        let metadata = fs::symlink_metadata(path)
            .map_err(|_| EndpointError::new("agent endpoint directory could not be inspected"))?;
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err(EndpointError::new(
                "agent endpoint directory must be a real directory",
            ));
        }
        if metadata.uid() != euid() {
            return Err(EndpointError::new(
                "agent endpoint directory must be owned by the current user",
            ));
        }
        let mode = metadata.mode() & 0o777;
        let forbidden = if strict { 0o077 } else { 0o022 };
        if mode & forbidden != 0 {
            return Err(EndpointError::new(
                "agent endpoint directory has unsafe permissions",
            ));
        }
        Ok(())
    }

    fn ensure_private_dir(path: &Path) -> Result<(), EndpointError> {
        match fs::symlink_metadata(path) {
            Ok(_) => validate_private_dir(path, true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                fs::create_dir(path)
                    .map_err(|_| EndpointError::new("could not create agent endpoint directory"))?;
                fs::set_permissions(path, fs::Permissions::from_mode(0o700))
                    .map_err(|_| EndpointError::new("could not secure agent endpoint directory"))?;
                validate_private_dir(path, true)
            }
            Err(_) => Err(EndpointError::new(
                "agent endpoint directory could not be inspected",
            )),
        }
    }

    fn default_endpoint_path() -> Result<PathBuf, EndpointError> {
        let uid = euid();
        if let Some(xdg) = env::var_os("XDG_RUNTIME_DIR") {
            let base = PathBuf::from(xdg);
            if base.is_absolute() && validate_private_dir(&base, true).is_ok() {
                let directory = base.join("skv-shim");
                ensure_private_dir(&directory)?;
                return Ok(directory.join("agent.sock"));
            }
        }
        let directory = env::temp_dir().join(format!("skv-shim-{uid}"));
        ensure_private_dir(&directory)?;
        Ok(directory.join("agent.sock"))
    }

    fn explicit_endpoint_path(path: &Path) -> Result<PathBuf, EndpointError> {
        if !path.is_absolute() {
            return Err(EndpointError::new("socket_path must be absolute"));
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .ok_or_else(|| EndpointError::new("socket_path has no parent directory"))?;
        validate_private_dir(parent, false)?;
        Ok(path.to_path_buf())
    }

    pub(crate) fn bind(config: &ShimConfig) -> Result<BoundEndpoint, EndpointError> {
        let path = match &config.socket_path {
            Some(path) => explicit_endpoint_path(path)?,
            None => default_endpoint_path()?,
        };
        if fs::symlink_metadata(&path).is_ok() {
            return Err(EndpointError::new(
                "agent endpoint already exists; refusing to overwrite it",
            ));
        }
        let listener = UnixListener::bind(&path)
            .map_err(|_| EndpointError::new("could not bind agent endpoint"))?;
        if fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).is_err() {
            let _ = fs::remove_file(&path);
            return Err(EndpointError::new("could not secure agent endpoint"));
        }
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.file_type().is_socket() => metadata,
            _ => {
                let _ = fs::remove_file(&path);
                return Err(EndpointError::new("agent endpoint was not created safely"));
            }
        };
        Ok(BoundEndpoint {
            listener,
            path,
            identity: (metadata.dev(), metadata.ino()),
        })
    }

    impl BoundEndpoint {
        pub(crate) fn description(&self) -> String {
            self.path.display().to_string()
        }

        pub(crate) async fn accept(&self) -> Result<PeerStream, EndpointError> {
            loop {
                let (stream, _) = self
                    .listener
                    .accept()
                    .await
                    .map_err(|_| EndpointError::new("could not accept agent connection"))?;
                match stream.peer_cred() {
                    Ok(cred) if cred.uid() == euid() => return Ok(stream),
                    _ => drop(stream),
                }
            }
        }
    }

    impl Drop for BoundEndpoint {
        fn drop(&mut self) {
            if let Ok(metadata) = fs::symlink_metadata(&self.path) {
                if metadata.file_type().is_socket()
                    && metadata.dev() == self.identity.0
                    && metadata.ino() == self.identity.1
                {
                    let _ = fs::remove_file(&self.path);
                }
            }
        }
    }
}

#[cfg(windows)]
mod windows {
    use tokio::net::windows::named_pipe::NamedPipeServer;
    use tokio::sync::Mutex;

    use super::EndpointError;
    use crate::config::ShimConfig;

    const PIPE_PREFIX: &str = r"\\.\pipe\";

    pub(crate) type PeerStream = NamedPipeServer;

    pub(crate) struct BoundEndpoint {
        name: String,
        current: Mutex<Option<NamedPipeServer>>,
    }

    fn endpoint_name(config: &ShimConfig) -> Result<String, EndpointError> {
        match &config.socket_path {
            Some(path) => {
                let name = path
                    .to_str()
                    .ok_or_else(|| EndpointError::new("socket_path must be valid Unicode"))?;
                if !name.starts_with(PIPE_PREFIX) || name.len() <= PIPE_PREFIX.len() {
                    return Err(EndpointError::new(
                        "Windows socket_path must be a named pipe under \\\\.\\pipe\\",
                    ));
                }
                Ok(name.to_owned())
            }
            None => {
                let sid = crate::win::current_user_sid()
                    .map_err(|_| EndpointError::new("could not determine current user SID"))?;
                Ok(format!("{PIPE_PREFIX}skv-agent-{}", sid.text))
            }
        }
    }

    pub(crate) fn name(config: &ShimConfig) -> Result<String, EndpointError> {
        endpoint_name(config)
    }

    pub(crate) fn bind(config: &ShimConfig) -> Result<BoundEndpoint, EndpointError> {
        let name = endpoint_name(config)?;
        let first = crate::win::create_private_pipe(&name, true).map_err(|_| {
            EndpointError::new("agent endpoint is already in use or could not be created")
        })?;
        Ok(BoundEndpoint {
            name,
            current: Mutex::new(Some(first)),
        })
    }

    impl BoundEndpoint {
        pub(crate) fn description(&self) -> String {
            self.name.clone()
        }

        pub(crate) async fn accept(&self) -> Result<PeerStream, EndpointError> {
            let mut guard = self.current.lock().await;
            let server = match guard.take() {
                Some(server) => server,
                None => match crate::win::create_private_pipe(&self.name, false) {
                    Ok(server) => server,
                    Err(_) => {
                        return Err(EndpointError::new("could not prepare agent endpoint"));
                    }
                },
            };
            if server.connect().await.is_err() {
                *guard = crate::win::create_private_pipe(&self.name, false).ok();
                return Err(EndpointError::new("could not accept agent connection"));
            }
            // If preparing the next instance fails, current stays empty and the next
            // accept call recreates it instead of permanently disabling the endpoint.
            *guard = crate::win::create_private_pipe(&self.name, false).ok();
            Ok(server)
        }
    }

}

#[cfg(unix)]
pub(crate) use unix::bind;
#[cfg(windows)]
pub(crate) use windows::bind;

use crate::config::ShimConfig;

pub(crate) fn name(config: &ShimConfig) -> Result<String, EndpointError> {
    #[cfg(unix)]
    {
        unix::name(config)
    }
    #[cfg(windows)]
    {
        windows::name(config)
    }
}

pub(crate) fn setup_hint(endpoint: &str) -> String {
    #[cfg(unix)]
    {
        format!(
            "set SSH_AUTH_SOCK={endpoint} or configure IdentityAgent {endpoint}"
        )
    }
    #[cfg(windows)]
    {
        format!("configure OpenSSH IdentityAgent {endpoint}")
    }
}
