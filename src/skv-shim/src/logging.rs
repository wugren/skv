use std::fs;
use std::path::{Path, PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use sha2::{Digest, Sha256};

const APP_NAME: &str = "skv-shim";
const LOG_DIRECTORY: &str = "logs";
const LOG_FILE_SIZE: u64 = 10 * 1024 * 1024;
const LOG_FILE_COUNT: usize = 10;
const LOG_SPEC: &str = "off,skv_shim=info";
const MAX_TEXT_CHARS: usize = 64;

pub(crate) fn init() -> Result<PathBuf, String> {
    let directory = prepare_directory()?;
    let path = directory
        .to_str()
        .ok_or_else(|| "log directory path is not valid UTF-8".to_owned())?;
    // sfo-log prefers RUST_LOG over the configured spec. Init runs before the
    // runtime worker threads are created, so no other thread accesses the env here.
    unsafe { std::env::remove_var("RUST_LOG"); }
    sfo_log::Logger::new(APP_NAME)
        .set_log_level(LOG_SPEC)
        .set_log_to_file(true)
        .set_log_path(path)
        .set_log_file_size(LOG_FILE_SIZE)
        .set_log_file_count(LOG_FILE_COUNT)
        .set_output_to_console(false)
        .start()
        .map_err(|_| "could not initialize shim logger".to_owned())?;
    Ok(directory)
}

fn prepare_directory() -> Result<PathBuf, String> {
    let base = crate::connection::directory()?;
    let directory = base.join(LOG_DIRECTORY);
    platform::prepare(&directory)?;
    Ok(directory)
}

pub(crate) fn key_fingerprint(blob: &[u8]) -> String {
    let digest = Sha256::digest(blob);
    format!("SHA256:{}", STANDARD_NO_PAD.encode(digest))
}

pub(crate) fn safe_text(text: &str) -> String {
    let mut truncated: String = text.chars().take(MAX_TEXT_CHARS).collect();
    if text.chars().nth(MAX_TEXT_CHARS).is_some() {
        truncated.push_str("...");
    }
    truncated.escape_debug().to_string()
}

#[cfg(unix)]
mod platform {
    use std::io;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};

    use super::*;

    pub(super) fn prepare(directory: &Path) -> Result<(), String> {
        match fs::symlink_metadata(directory) {
            Ok(metadata) => check(directory, &metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(directory)
                    .map_err(|_| "could not create log directory".to_owned())?;
                fs::set_permissions(directory, fs::Permissions::from_mode(0o700))
                    .map_err(|_| "could not secure log directory".to_owned())?;
                let metadata = fs::symlink_metadata(directory)
                    .map_err(|_| "log directory could not be inspected".to_owned())?;
                check(directory, &metadata)?;
            }
            Err(_) => return Err("log directory could not be inspected".into()),
        }
        Ok(())
    }

    fn check(directory: &Path, metadata: &fs::Metadata) -> Result<(), String> {
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err("log directory must be a real directory".into());
        }
        let uid = unsafe { libc::geteuid() };
        if metadata.uid() != uid {
            return Err("log directory must be owned by the current user".into());
        }
        if metadata.mode() & 0o077 != 0 {
            return Err("log directory must not be accessible by other users".into());
        }
        if fs::symlink_metadata(directory)
            .map(|current| current.dev() != metadata.dev() || current.ino() != metadata.ino())
            .unwrap_or(true)
        {
            return Err("log directory changed during inspection".into());
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use std::io;

    use super::*;

    pub(super) fn prepare(directory: &Path) -> Result<(), String> {
        match fs::symlink_metadata(directory) {
            Ok(metadata) => check(&metadata)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(directory)
                    .map_err(|_| "could not create log directory".to_owned())?;
                let metadata = fs::symlink_metadata(directory)
                    .map_err(|_| "log directory could not be inspected".to_owned())?;
                check(&metadata)?;
            }
            Err(_) => return Err("log directory could not be inspected".into()),
        }
        crate::win::verify_private_file(directory)
            .map_err(|_| "log directory must be owned by the current user".to_owned())
    }

    fn check(metadata: &fs::Metadata) -> Result<(), String> {
        if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
            return Err("log directory must be a real directory".into());
        }
        Ok(())
    }
}
