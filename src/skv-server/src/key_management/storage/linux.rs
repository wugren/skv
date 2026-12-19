use super::*;
use std::{
    fs::{self, OpenOptions},
    path::PathBuf,
};

fn owner_only(meta: &fs::Metadata) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    // SAFETY: geteuid has no pointer arguments or preconditions.
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
        return Err(KeyError::UnsupportedStorage);
    }
    Ok(())
}

fn options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true);
    {
        use std::os::unix::fs::OpenOptionsExt;
        options
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    options
}

pub(super) fn prepare(parent: &Path) -> Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    if parent.exists() {
        return Ok(());
    }
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)?;
    Ok(())
}

fn linux_mount(directory: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    let fd = directory.as_raw_fd();
    let info = fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))?;
    let mount_id = info
        .lines()
        .find_map(|line| line.strip_prefix("mnt_id:").map(str::trim))
        .ok_or(KeyError::UnsupportedStorage)?;
    let mounts = fs::read_to_string("/proc/self/mountinfo")?;
    let (before, after) = mounts
        .lines()
        .filter_map(|line| line.split_once(" - "))
        .find(|(before, _)| before.split_ascii_whitespace().next() == Some(mount_id))
        .ok_or(KeyError::UnsupportedStorage)?;
    let mut fs_fields = after.split_ascii_whitespace();
    if fs_fields.next() != Some("ext4")
        || before
            .split_ascii_whitespace()
            .nth(5)
            .is_none_or(|opts| !opts.split(',').any(|opt| opt == "rw"))
        || fs_fields.nth(1).is_none_or(|opts| {
            opts.split(',')
                .any(|opt| matches!(opt, "nobarrier" | "barrier=0" | "noload" | "norecovery"))
        })
    {
        return Err(KeyError::UnsupportedStorage);
    }
    // Use the opened directory, not a mutable pathname, for every child lookup.
    Ok(())
}

pub(super) fn directory(parent: &Path) -> Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    let directory = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
        .open(parent)?;
    owner_only(&directory.metadata()?)?;
    linux_mount(&directory)?;
    Ok(directory)
}

fn child(dir: &File, name: &str) -> PathBuf {
    use std::os::fd::AsRawFd;
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd())).join(name)
}

pub(super) fn open(dir: &File, name: &str, mode: Mode) -> Result<File> {
    let mut opts = options();
    match mode {
        Mode::Read => {}
        Mode::Lock => {
            opts.write(true).create(true);
        }
        Mode::New => {
            opts.write(true).create_new(true);
        }
    }
    let file = opts.open(child(dir, name))?;
    let meta = file.metadata()?;
    owner_only(&meta)?;
    if !meta.is_file() {
        return Err(KeyError::UnsupportedStorage);
    }
    Ok(file)
}

pub(super) fn bundle(path: &Path) -> Result<File> {
    Ok(options().open(path)?)
}

pub(super) fn remove(dir: &File, name: &str) -> Result<()> {
    match fs::remove_file(child(dir, name)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => Ok(result?),
    }
}

pub(super) fn install(dir: &File, stage: &str, target: &str, replace: bool) -> Result<()> {
    let (from, to) = (child(dir, stage), child(dir, target));
    if replace {
        fs::rename(from, to)?;
    } else {
        fs::hard_link(from, to)?;
    }
    Ok(())
}

pub(super) fn sync(dir: &File) -> Result<()> {
    Ok(dir.sync_all()?)
}
pub(super) fn flush(file: &File) -> Result<()> {
    Ok(file.sync_all()?)
}
