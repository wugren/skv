use super::*;
use std::{
    ffi::OsString,
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::{Component, PathBuf, Prefix},
    ptr::{null, null_mut},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

fn check(ok: i32) -> Result<()> {
    if ok == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

// The token buffer includes the SID referenced by TOKEN_USER. Keep both it
// and the absolute security descriptor alive for the entire create call.
fn private<T>(operation: impl FnOnce(&SECURITY_ATTRIBUTES, PSID) -> Result<T>) -> Result<T> {
    unsafe {
        let mut token = null_mut();
        check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        let token = OwnedHandle::from_raw_handle(token);
        let mut user = [0usize; 64];
        let mut len = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            user.as_mut_ptr().cast(),
            size_of_val(&user) as u32,
            &mut len,
        ))?;
        let sid = (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid;
        let mut storage = [0u32; 64];
        let acl = storage.as_mut_ptr().cast();
        check(InitializeAcl(
            acl,
            size_of_val(&storage) as u32,
            ACL_REVISION,
        ))?;
        check(AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, sid))?;
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let sd = (&raw mut descriptor).cast();
        check(InitializeSecurityDescriptor(sd, 1))?;
        check(SetSecurityDescriptorOwner(sd, sid, 0))?;
        check(SetSecurityDescriptorDacl(sd, 1, acl, 0))?;
        check(SetSecurityDescriptorControl(
            sd,
            SE_DACL_PROTECTED,
            SE_DACL_PROTECTED,
        ))?;
        operation(
            &SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd,
                bInheritHandle: 0,
            },
            sid,
        )
    }
}

fn validate_acl(file: &File, sid: PSID) -> Result<()> {
    unsafe {
        let mut owner = null_mut();
        let mut acl = null_mut();
        let mut sd = null_mut();
        let status = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut sd,
        );
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32).into());
        }
        // owner, acl and ace all borrow the returned LocalAlloc descriptor.
        let mut control = 0;
        let mut revision = 0;
        let mut ace = null_mut();
        let valid = !owner.is_null()
            && EqualSid(owner, sid) != 0
            && GetSecurityDescriptorControl(sd, &mut control, &mut revision) != 0
            && control & SE_DACL_PROTECTED != 0
            && !acl.is_null()
            && IsValidAcl(acl) != 0
            && (*acl).AceCount == 1
            && GetAce(acl, 0, &mut ace) != 0
            && {
                let allow = ace.cast::<ACCESS_ALLOWED_ACE>();
                // ACCESS_ALLOWED_ACE_TYPE is zero. Short circuit before
                // reading the variable-size SID of any other ACE type.
                (*allow).Header.AceType == 0
                    && (*allow).Header.AceFlags == 0
                    && (*allow).Mask == FILE_ALL_ACCESS
                    && EqualSid((&raw mut (*allow).SidStart).cast(), sid) != 0
            };
        LocalFree(sd);
        if !valid {
            return Err(KeyError::UnsupportedStorage);
        }
    }
    Ok(())
}

fn wide(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}

// GUID paths exclude UNC shares and mapped network drives, and keep later
// operations independent of changes to drive-letter mappings.
fn pinned(dir: &File) -> Result<PathBuf> {
    let mut buf = vec![0u16; 32768];
    let n = unsafe {
        GetFinalPathNameByHandleW(
            dir.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_GUID,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return Err(KeyError::UnsupportedStorage);
    }
    Ok(PathBuf::from(OsString::from_wide(&buf[..n])))
}

fn inspect(file: &File, directory: bool) -> Result<()> {
    unsafe {
        let h = file.as_raw_handle();
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let mut fs = [0u16; 32];
        if GetFileType(h) != FILE_TYPE_DISK
            || GetFileInformationByHandle(h, &mut info) == 0
            || info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
            || GetVolumeInformationByHandleW(
                h,
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                fs.as_mut_ptr(),
                fs.len() as u32,
            ) == 0
            || !fs[..5].iter().copied().eq("NTFS\0".encode_utf16())
        {
            return Err(KeyError::UnsupportedStorage);
        }
    }
    Ok(())
}

fn acquire(
    path: &Path,
    access: u32,
    share: u32,
    disposition: u32,
    attributes: *const SECURITY_ATTRIBUTES,
    is_dir: bool,
) -> Result<File> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT
        | if is_dir {
            FILE_FLAG_BACKUP_SEMANTICS
        } else {
            FILE_FLAG_WRITE_THROUGH
        };
    let file = unsafe {
        let h = CreateFileW(
            wide(path).as_ptr(),
            access,
            share,
            attributes,
            disposition,
            flags,
            null_mut(),
        );
        if h == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error().into());
        }
        File::from_raw_handle(h)
    };
    inspect(&file, is_dir)?;
    Ok(file)
}

fn leaf(name: &std::ffi::OsStr) -> Result<()> {
    let s = name.to_string_lossy();
    if s.is_empty() || s.contains(['/', '\\', ':', '\0']) || s.ends_with(['.', ' ']) {
        return Err(KeyError::InvalidInput);
    }
    Ok(())
}

// Walk from a local drive root, opening each component without following
// reparse points. Deny delete sharing while resolving the next component.
fn walk(parent: &Path, create: bool, secure: bool) -> Result<File> {
    let absolute = std::path::absolute(parent)?;
    let mut components = absolute.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(KeyError::UnsupportedStorage);
    };
    let (Prefix::Disk(drive) | Prefix::VerbatimDisk(drive)) = prefix.kind() else {
        return Err(KeyError::UnsupportedStorage);
    };
    let root = PathBuf::from(format!("{}:\\", drive as char));
    let get = |path: &Path| {
        acquire(
            path,
            FILE_READ_ATTRIBUTES | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            OPEN_EXISTING,
            null(),
            true,
        )
    };
    let mut dir = get(&root)?;
    let mut path = pinned(&dir)?;
    private(|sa, sid| {
        for part in components {
            let name = match part {
                Component::RootDir | Component::CurDir => continue,
                Component::Normal(name) => name,
                _ => return Err(KeyError::UnsupportedStorage),
            };
            leaf(name)?;
            path.push(name);
            if create && unsafe { CreateDirectoryW(wide(&path).as_ptr(), sa) } == 0 {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::AlreadyExists {
                    return Err(error.into());
                }
            }
            dir = get(&path)?;
        }
        if secure {
            validate_acl(&dir, sid)?;
        }
        Ok(dir)
    })
}

pub(super) fn prepare(parent: &Path) -> Result<()> {
    walk(parent, true, true).map(drop)
}

pub(super) fn directory(parent: &Path) -> Result<File> {
    walk(parent, false, true)
}

fn child(dir: &File, name: &std::ffi::OsStr) -> Result<PathBuf> {
    leaf(name)?;
    Ok(pinned(dir)?.join(name))
}

fn checked(path: &Path, access: u32, share: u32, disposition: u32) -> Result<File> {
    private(|sa, sid| {
        let file = acquire(
            path,
            access | READ_CONTROL | FILE_READ_ATTRIBUTES,
            share,
            disposition,
            sa,
            false,
        )?;
        validate_acl(&file, sid)?;
        Ok(file)
    })
}

pub(super) fn open(dir: &File, name: &str, mode: Mode) -> Result<File> {
    let (access, share, disposition) = match mode {
        Mode::Read => (GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING),
        Mode::Lock => (
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            OPEN_ALWAYS,
        ),
        Mode::New => (GENERIC_WRITE, 0, CREATE_NEW),
    };
    checked(&child(dir, name.as_ref())?, access, share, disposition)
}

pub(super) fn bundle(path: &Path) -> Result<File> {
    let name = path.file_name().ok_or(KeyError::InvalidInput)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let dir = walk(parent, false, false)?;
    checked(
        &child(&dir, name)?,
        GENERIC_READ,
        FILE_SHARE_READ,
        OPEN_EXISTING,
    )
}

pub(super) fn remove(dir: &File, name: &str) -> Result<()> {
    let path = child(dir, name.as_ref())?;
    let file = match checked(&path, DELETE | FILE_READ_ATTRIBUTES, 0, OPEN_EXISTING) {
        Err(KeyError::Io(io::ErrorKind::NotFound)) => return Ok(()),
        other => other?,
    };
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    unsafe {
        check(SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&raw const info).cast(),
            size_of_val(&info) as u32,
        ))
    }
}

pub(super) fn install(dir: &File, stage: &str, target: &str, replace: bool) -> Result<()> {
    let from = child(dir, stage.as_ref())?;
    let to = child(dir, target.as_ref())?;
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let _source = checked(&from, GENERIC_READ, share, OPEN_EXISTING)?;
    // NTFS may reject replacement while the destination handle is open. The caller holds vault.lock.
    match checked(&to, FILE_READ_ATTRIBUTES, share, OPEN_EXISTING) {
        Ok(file) => drop(file),
        Err(KeyError::Io(io::ErrorKind::NotFound)) => (),
        Err(error) => return Err(error),
    };
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    unsafe { check(MoveFileExW(wide(&from).as_ptr(), wide(&to).as_ptr(), flags)) }
}

pub(super) fn sync(dir: &File) -> Result<()> {
    // Windows has no portable directory fsync. Each install uses WRITE_THROUGH.
    inspect(dir, true)
}

pub(super) fn flush(file: &File) -> Result<()> {
    Ok(file.sync_all()?)
}
