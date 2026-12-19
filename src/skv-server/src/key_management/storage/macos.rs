use super::*;
use std::{
    ffi::{CStr, CString},
    os::{
        fd::{AsRawFd, FromRawFd, RawFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
};

unsafe extern "C" {
    fn acl_get_fd(fd: RawFd) -> *mut libc::c_void;
    fn acl_free(acl: *mut libc::c_void) -> libc::c_int;
}

fn check(rc: libc::c_int) -> Result<()> {
    if rc == -1 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

fn apfs(file: &File) -> Result<()> {
    let mut info = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: fstatfs initializes the output on success.
    let info = unsafe {
        check(libc::fstatfs(file.as_raw_fd(), info.as_mut_ptr()))?;
        info.assume_init()
    };
    let flags = info.f_flags as libc::c_int;
    if flags & libc::MNT_LOCAL == 0
        || flags & (libc::MNT_IGNORE_OWNERSHIP | libc::MNT_RDONLY) != 0
        || !info
            .f_fstypename
            .map(|byte| byte as u8)
            .starts_with(b"apfs\0")
    {
        return Err(KeyError::UnsupportedStorage);
    }
    Ok(())
}

fn private(file: File, is_dir: bool) -> Result<File> {
    let meta = file.metadata()?;
    // SAFETY: geteuid has no preconditions.
    if meta.uid() != unsafe { libc::geteuid() }
        || meta.mode() & 0o7077 != 0
        || (is_dir && !meta.is_dir())
        || (!is_dir && (!meta.is_file() || meta.nlink() != 1))
    {
        return Err(KeyError::UnsupportedStorage);
    }
    apfs(&file)?;
    // Darwin reports ENOENT for an absent FILESEC_ACL. Fail closed on
    // lookup errors and on any extended ACL, including inherited entries.
    // SAFETY: the descriptor is live and we release each returned ACL once.
    unsafe {
        let acl = acl_get_fd(file.as_raw_fd());
        if !acl.is_null() {
            acl_free(acl);
            return Err(KeyError::UnsupportedStorage);
        }
        if io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT) {
            return Err(KeyError::UnsupportedStorage);
        }
    }
    Ok(file)
}

fn leaf(name: &str) -> Result<CString> {
    if matches!(name, "" | "." | "..") || name.contains('/') {
        return Err(KeyError::InvalidInput);
    }
    CString::new(name).map_err(|_| KeyError::InvalidInput)
}

fn acquire(fd: RawFd, path: &CStr, flags: libc::c_int) -> Result<File> {
    let flags = flags | libc::O_CLOEXEC | libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK;
    // SAFETY: path is terminated, mode is promoted for the variadic ABI,
    // and only a newly acquired descriptor is transferred to File.
    unsafe {
        let raw = libc::openat(fd, path.as_ptr(), flags, 0o600 as libc::c_int);
        if raw == -1 {
            let err = io::Error::last_os_error();
            return match err.raw_os_error() {
                Some(libc::ELOOP | libc::EISDIR | libc::ENOTDIR) => {
                    Err(KeyError::UnsupportedStorage)
                }
                _ => Err(err.into()),
            };
        }
        Ok(File::from_raw_fd(raw))
    }
}

fn path_open(path: &Path, flags: libc::c_int) -> Result<File> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(|_| KeyError::InvalidInput)?;
    acquire(libc::AT_FDCWD, &path, flags)
}

const DIR: libc::c_int = libc::O_RDONLY | libc::O_DIRECTORY;

fn ensure_dir(path: &Path) -> Result<File> {
    match path_open(path, DIR) {
        Err(KeyError::Io(io::ErrorKind::NotFound)) => {}
        result => return result,
    }
    let base = path.parent().ok_or(KeyError::InvalidInput)?;
    let base = ensure_dir(if base.as_os_str().is_empty() {
        Path::new(".")
    } else {
        base
    })?;
    apfs(&base)?;
    let name = CString::new(path.file_name().ok_or(KeyError::InvalidInput)?.as_bytes())
        .map_err(|_| KeyError::InvalidInput)?;
    let fd = base.as_raw_fd();
    // SAFETY: base stays open and name is a terminated single component.
    if unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) } == -1 {
        let err = io::Error::last_os_error();
        if err.kind() != io::ErrorKind::AlreadyExists {
            return Err(err.into());
        }
    }
    private(acquire(fd, &name, DIR)?, true)
}

pub(super) fn prepare(parent: &Path) -> Result<()> {
    private(ensure_dir(parent)?, true).map(drop)
}

pub(super) fn directory(parent: &Path) -> Result<File> {
    private(path_open(parent, DIR)?, true)
}

pub(super) fn open(dir: &File, name: &str, mode: Mode) -> Result<File> {
    let flags = match mode {
        Mode::Read => libc::O_RDONLY,
        Mode::Lock => libc::O_RDWR | libc::O_CREAT,
        Mode::New => libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
    };
    private(acquire(dir.as_raw_fd(), &leaf(name)?, flags)?, false)
}

pub(super) fn bundle(path: &Path) -> Result<File> {
    private(path_open(path, libc::O_RDONLY)?, false)
}

fn existing(dir: &File, name: &str) -> Result<Option<File>> {
    match open(dir, name, Mode::Read) {
        Err(KeyError::Io(io::ErrorKind::NotFound)) => Ok(None),
        result => result.map(Some),
    }
}

pub(super) fn remove(dir: &File, name: &str) -> Result<()> {
    let Some(_file) = existing(dir, name)? else {
        return Ok(());
    };
    let name = leaf(name)?;
    // SAFETY: the pinned directory and terminated name live through unlinkat.
    match check(unsafe { libc::unlinkat(dir.as_raw_fd(), name.as_ptr(), 0) }) {
        Err(KeyError::Io(io::ErrorKind::NotFound)) => Ok(()),
        result => result,
    }
}

pub(super) fn install(dir: &File, stage: &str, target: &str, replace: bool) -> Result<()> {
    let _source = open(dir, stage, Mode::Read)?;
    let _destination = existing(dir, target)?;
    let stage = leaf(stage)?;
    let target = leaf(target)?;
    let fd = dir.as_raw_fd();
    let flags = if replace { 0 } else { libc::RENAME_EXCL };
    // SAFETY: both names are live single components relative to the same open directory.
    check(unsafe { libc::renameatx_np(fd, stage.as_ptr(), fd, target.as_ptr(), flags) })
}

pub(super) fn sync(dir: &File) -> Result<()> {
    dir.sync_all()?;
    flush(dir)
}

pub(super) fn flush(file: &File) -> Result<()> {
    // SAFETY: F_FULLFSYNC requires only a live descriptor and no third argument.
    check(unsafe { libc::fcntl(file.as_raw_fd(), libc::F_FULLFSYNC) })
}
