use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Args};
use serde::Serialize;
use zeroize::Zeroizing;

use crate::config::{
    self, DEFAULT_CONNECT_TIMEOUT_MS, DEFAULT_REQUEST_TIMEOUT_MS, MAX_CONFIG_BYTES,
    MAX_TIMEOUT_MS, ShimConfig,
};

const GENERATED: &str = "connection.yaml";

#[derive(Args)]
#[command(
    group(ArgGroup::new("credential").required(true)
        .args(["auth_key", "auth_key_env", "auth_key_stdin"])),
    after_help = "Example: skv-shim connect --server-url https://skv.example.invalid --auth-key-env SKV_TOKEN\n\
                  The raw token is saved in plaintext in your private connection.yaml."
)]
pub(crate) struct ConnectArgs {
    /// HTTPS URL of skv-server (HTTP is allowed on loopback)
    #[arg(long, value_name = "url")]
    server_url: String,

    /// Raw token. Visible in shell history and process arguments. Prefer --auth-key-env or --auth-key-stdin
    #[arg(long, value_name = "token")]
    auth_key: Option<String>,

    /// Read the raw token from this environment variable
    #[arg(long, value_name = "name")]
    pub(crate) auth_key_env: Option<String>,

    /// Read the raw token from standard input, with one optional trailing newline
    #[arg(long)]
    auth_key_stdin: bool,

    /// Local Agent socket or Windows named pipe (defaults to the current user's endpoint)
    #[arg(long, value_name = "path")]
    socket_path: Option<PathBuf>,

    /// Connection timeout in milliseconds
    #[arg(long, default_value_t = DEFAULT_CONNECT_TIMEOUT_MS, value_parser = clap::value_parser!(u64).range(1..=MAX_TIMEOUT_MS))]
    connect_timeout_ms: u64,

    /// Request timeout in milliseconds
    #[arg(long, default_value_t = DEFAULT_REQUEST_TIMEOUT_MS, value_parser = clap::value_parser!(u64).range(1..=MAX_TIMEOUT_MS))]
    request_timeout_ms: u64,
}

pub(crate) fn parse_args(args: ConnectArgs) -> Result<ShimConfig, String> {
    let server_url = config::parse_server_url(&args.server_url).map_err(|e| e.0)?;
    let auth_key = match (args.auth_key, args.auth_key_env, args.auth_key_stdin) {
        (Some(key), None, false) => Zeroizing::new(key),
        (None, Some(name), false) if !name.is_empty() && !name.contains('=') => {
            Zeroizing::new(std::env::var(name).map_err(|_| "could not read auth key environment variable")?)
        }
        (None, None, true) => {
            // Bound input well above the fixed-length token. Never trim arbitrary whitespace.
            let mut key = Zeroizing::new(String::with_capacity(256));
            io::stdin().lock().take(256).read_to_string(&mut key)
                .map_err(|_| "could not read auth key from standard input")?;
            if key.ends_with('\n') {
                key.pop();
                if key.ends_with('\r') {
                    key.pop();
                }
            }
            key
        }
        _ => return Err("provide exactly one auth key source".into()),
    };
    config::validate_auth_key(&auth_key).map_err(|e| e.0)?;
    let config = ShimConfig {
        server_url,
        auth_key,
        socket_path: args.socket_path,
        connect_timeout_ms: args.connect_timeout_ms,
        request_timeout_ms: args.request_timeout_ms,
    };
    crate::endpoint::name(&config).map_err(|e| e.0)?;
    Ok(config)
}

// JSON is a YAML subset. A borrowed struct fixes the field order for the ready
// fingerprint and lets the serializer escape all user-supplied strings.
pub(crate) fn encode(config: &ShimConfig) -> Result<Zeroizing<Vec<u8>>, String> {
    #[derive(Serialize)]
    struct Stored<'a> {
        server_url: &'a str,
        auth_key: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        socket_path: Option<&'a Path>,
        connect_timeout_ms: u64,
        request_timeout_ms: u64,
    }
    let stored = Stored {
        server_url: config.server_url.as_str(),
        auth_key: &config.auth_key,
        socket_path: config.socket_path.as_deref(),
        connect_timeout_ms: config.connect_timeout_ms,
        request_timeout_ms: config.request_timeout_ms,
    };
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_CONFIG_BYTES));
    serde_json::to_writer(&mut *bytes, &stored).map_err(|_| "could not encode connection")?;
    if bytes.len() > MAX_CONFIG_BYTES {
        return Err("configuration file exceeds 64 KiB".into());
    }
    Ok(bytes)
}

pub(crate) fn directory() -> Result<PathBuf, String> {
    let mut dir = config::default_config_path().map_err(|e| e.0)?;
    dir.pop();
    if !dir.is_absolute() {
        return Err("configuration directory must be absolute".into());
    }
    platform::create_directory(&dir)?;
    platform::check_directory(&dir)?;
    Ok(dir)
}

pub(crate) fn selected_path() -> Result<PathBuf, String> {
    let legacy = config::default_config_path().map_err(|e| e.0)?;
    let path = legacy.with_file_name(GENERATED);
    // A dangling symlink or unreadable file must never select a different identity.
    match fs::symlink_metadata(&path) {
        Ok(_) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(legacy),
        Err(_) => Err("could not inspect connection.yaml".into()),
    }
}

pub(crate) fn load_selected() -> Result<ShimConfig, String> {
    let path = selected_path()?;
    let config = if path.ends_with(GENERATED) {
        let dir = path.parent().ok_or("missing configuration directory")?;
        let bytes = snapshot(dir)?.ok_or("connection.yaml disappeared")?;
        config::parse(&bytes)
    } else {
        config::load_from(&path)
    };
    config.map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Read,
    Lock,
    New,
}

pub(crate) fn open_private(path: &Path) -> Result<File, String> {
    platform::open(path, Mode::Lock).map_err(|_| "could not open private lock file".into())
}

fn existing(dir: &Path) -> Result<Option<File>, String> {
    platform::check_directory(dir)?;
    match platform::open(&dir.join(GENERATED), Mode::Read) {
        Ok(file) => Ok(Some(file)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("connection.yaml is unsafe or unreadable".into()),
    }
}

pub(crate) fn snapshot(dir: &Path) -> Result<Option<Zeroizing<Vec<u8>>>, String> {
    existing(dir)?.map(config::read_bytes).transpose().map_err(|e| e.0)
}

pub(crate) fn save(dir: &Path, bytes: Option<&[u8]>) -> Result<(), String> {
    let path = dir.join(GENERATED);
    let present = existing(dir)?.is_some();
    let Some(bytes) = bytes else {
        if present {
            fs::remove_file(path).map_err(|_| "could not remove connection.yaml")?;
        }
        return Ok(());
    };
    let mut nonce = [0u8; 16];
    getrandom::getrandom(&mut nonce).map_err(|_| "could not choose private temporary filename")?;
    let temp = dir.join(format!(".connection-{:032x}.tmp", u128::from_ne_bytes(nonce)));
    let mut file = platform::open(&temp, Mode::New)
        .map_err(|_| "could not create private temporary configuration")?;
    let result = (|| {
        file.write_all(bytes).and_then(|_| file.sync_all())
            .map_err(|_| "could not write private configuration")?;
        drop(file);
        // The transaction lock serializes shim writers. Recheck for manual
        // replacements before committing and leave unsafe destinations untouched.
        if existing(dir)?.is_some() != present {
            return Err("connection.yaml changed during save".into());
        }
        fs::rename(&temp, path).map_err(|_| "could not replace connection.yaml".into())
    })();
    if result.is_err() {
        fs::remove_file(temp).map_err(|_| "could not clean up private temporary configuration")?;
    }
    result
}

#[cfg(unix)]
mod platform {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

    use super::*;

    pub(super) fn create_directory(dir: &Path) -> Result<(), String> {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
            .map_err(|_| "could not create configuration directory".into())
    }

    pub(super) fn check_directory(dir: &Path) -> Result<(), String> {
        config::check_parent_permissions(&dir.join(GENERATED)).map_err(|e| e.0)
    }

    pub(super) fn open(path: &Path, mode: Mode) -> io::Result<File> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(mode != Mode::Read)
            .create(mode == Mode::Lock)
            .create_new(mode == Mode::New)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() || metadata.nlink() != 1
            || config::check_file_permissions(path, &metadata).is_err()
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(file)
    }
}

#[cfg(windows)]
mod platform {
    use std::mem::size_of;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::null_mut;

    use windows_sys::Win32::{
        Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE, LocalFree},
        Security::{Authorization::*, *},
        Storage::FileSystem::*,
        System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
    };

    use super::*;

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str().encode_wide().chain([0]).collect()
    }

    // LocalFree owns both descriptors returned by the Windows security APIs.
    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0); }
        }
    }

    impl Descriptor {
        fn private() -> io::Result<Self> {
            let sid = crate::win::current_user_sid().map_err(|_| io::ErrorKind::PermissionDenied)?;
            let sddl = format!("O:{}D:P(A;OICI;FA;;;{})\0", sid.text, sid.text);
            let mut descriptor = null_mut();
            unsafe {
                if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.encode_utf16().collect::<Vec<_>>().as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    null_mut(),
                ) == 0 {
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(Self(descriptor))
        }

        fn attributes(&self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.0,
                bInheritHandle: 0,
            }
        }

        fn verify(&self, file: &File, directory: bool) -> io::Result<()> {
            // Inspect the opened object, never a second lookup of its path.
            unsafe {
                let h = file.as_raw_handle();
                let mut info = BY_HANDLE_FILE_INFORMATION::default();
                if GetFileType(h) != FILE_TYPE_DISK
                    || GetFileInformationByHandle(h, &mut info) == 0
                    || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
                    || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
                    || (!directory && info.nNumberOfLinks != 1)
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                let mut sid = null_mut();
                let mut defaulted = 0;
                let mut owner = null_mut();
                let mut acl = null_mut();
                let mut sd = null_mut();
                if GetSecurityDescriptorOwner(self.0, &mut sid, &mut defaulted) == 0
                    || sid.is_null()
                    || GetSecurityInfo(
                        h, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &mut owner, null_mut(), &mut acl, null_mut(), &mut sd,
                    ) != 0
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                // owner, acl and each ACE borrow the returned descriptor.
                let _descriptor = Descriptor(sd);
                if owner.is_null() || EqualSid(owner, sid) == 0
                    || acl.is_null() || IsValidAcl(acl) == 0 || (*acl).AceCount == 0
                {
                    return Err(io::ErrorKind::PermissionDenied.into());
                }
                for index in 0..(*acl).AceCount {
                    let mut raw = null_mut();
                    if GetAce(acl, index.into(), &mut raw) == 0 {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let header = &*raw.cast::<ACE_HEADER>();
                    if header.AceType as u32 == ACCESS_DENIED_ACE_TYPE
                        || header.AceFlags as u32 & INHERIT_ONLY_ACE != 0
                    {
                        continue;
                    }
                    if header.AceType as u32 != ACCESS_ALLOWED_ACE_TYPE {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                    let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
                    let trustee = (&raw mut (*ace).SidStart).cast();
                    if EqualSid(trustee, sid) != 0 {
                        continue;
                    }
                    // Existing config directories may inherit profile ACLs.
                    // Generated files and locks never allow another principal.
                    let write = FILE_ADD_FILE | FILE_ADD_SUBDIRECTORY | FILE_DELETE_CHILD
                        | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA | DELETE | WRITE_DAC | WRITE_OWNER;
                    if !directory || ((*ace).Mask & write != 0
                        && (IsWellKnownSid(trustee, WinWorldSid) != 0
                            || IsWellKnownSid(trustee, WinBuiltinUsersSid) != 0
                            || IsWellKnownSid(trustee, WinAuthenticatedUserSid) != 0))
                    {
                        return Err(io::ErrorKind::PermissionDenied.into());
                    }
                }
            }
            Ok(())
        }
    }

    pub(super) fn create_directory(dir: &Path) -> Result<(), String> {
        let error = "could not create configuration directory";
        fs::create_dir_all(dir.parent().ok_or(error)?).map_err(|_| error)?;
        let security = Descriptor::private().map_err(|_| error)?;
        if unsafe { CreateDirectoryW(wide(dir).as_ptr(), &security.attributes()) } == 0
            && io::Error::last_os_error().kind() != io::ErrorKind::AlreadyExists
        {
            return Err(error.into());
        }
        Ok(())
    }

    pub(super) fn check_directory(dir: &Path) -> Result<(), String> {
        use std::os::windows::fs::OpenOptionsExt;
        let file = fs::OpenOptions::new()
            .access_mode(FILE_READ_ATTRIBUTES | READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
            .map_err(|_| "could not inspect configuration directory")?;
        Descriptor::private().and_then(|sd| sd.verify(&file, true))
            .map_err(|_| "configuration directory is unsafe".into())
    }

    pub(super) fn open(path: &Path, mode: Mode) -> io::Result<File> {
        let security = Descriptor::private()?;
        let (access, share, disposition) = match mode {
            Mode::Read => (GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, OPEN_EXISTING),
            Mode::Lock => (GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, OPEN_ALWAYS),
            Mode::New => (GENERIC_READ | GENERIC_WRITE, 0, CREATE_NEW),
        };
        let file = unsafe {
            let handle = CreateFileW(
                wide(path).as_ptr(), access, share, &security.attributes(),
                disposition, FILE_FLAG_OPEN_REPARSE_POINT, null_mut(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            File::from_raw_handle(handle)
        };
        security.verify(&file, false)?;
        Ok(file)
    }
}
