use std::ffi::OsStr;
use std::io;
use std::mem::size_of;
use std::os::windows::ffi::OsStrExt;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, LocalFree, HANDLE, HLOCAL, WIN32_ERROR};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
    GetNamedSecurityInfoW, SE_FILE_OBJECT, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    EqualSid, GetLengthSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

#[derive(Clone)]
pub(crate) struct UserSid {
    bytes: Vec<u8>,
    pub(crate) text: String,
}

fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(std::iter::once(0)).collect()
}

fn wide_str(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub(crate) fn current_user_sid() -> Result<UserSid, String> {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err("could not read current user token".into());
        }
        let result = (|| {
            let mut buffer = [0u64; 64];
            let mut needed = 0u32;
            if GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                size_of::<[u64; 64]>() as u32,
                &mut needed,
            ) == 0
            {
                return Err("could not read current user information".into());
            }
            let user = &*(buffer.as_ptr() as *const TOKEN_USER);
            let sid = user.User.Sid;
            if sid.is_null() {
                return Err("current user SID is unavailable".into());
            }
            let length = GetLengthSid(sid) as usize;
            if length == 0 {
                return Err("current user SID is unavailable".into());
            }
            let bytes = std::slice::from_raw_parts(sid as *const u8, length).to_vec();
            let mut text_ptr = ptr::null_mut();
            if ConvertSidToStringSidW(sid, &mut text_ptr) == 0 || text_ptr.is_null() {
                return Err("could not format current user SID".into());
            }
            let mut len = 0;
            while *text_ptr.add(len) != 0 {
                len += 1;
            }
            let text = String::from_utf16_lossy(std::slice::from_raw_parts(text_ptr, len));
            LocalFree(text_ptr as HLOCAL);
            Ok(UserSid { bytes, text })
        })();
        CloseHandle(token);
        result
    }
}

pub(crate) fn verify_private_file(path: &std::path::Path) -> Result<(), String> {
    let sid = current_user_sid()?;
    let path_wide = wide(path.as_os_str());
    unsafe {
        let mut owner: PSID = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status: WIN32_ERROR = GetNamedSecurityInfoW(
            path_wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return Err("configuration file security could not be inspected".into());
        }
        let result = (|| {
            if owner.is_null() {
                return Err("configuration file owner could not be inspected".into());
            }
            let own = sid.bytes.as_ptr() as *mut std::ffi::c_void;
            if EqualSid(owner, own) == 0 {
                return Err("configuration file must be owned by the current user".into());
            }
            Ok(())
        })();
        if !descriptor.is_null() {
            LocalFree(descriptor as HLOCAL);
        }
        result
    }
}

pub(crate) fn verify_private_directory_parent(path: &std::path::Path) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .ok_or_else(|| "configuration directory could not be inspected".to_string())?;
    let metadata = std::fs::symlink_metadata(parent)
        .map_err(|_| "configuration directory could not be inspected".to_string())?;
    if !metadata.file_type().is_dir() || metadata.file_type().is_symlink() {
        return Err("configuration directory must be a real directory".into());
    }
    Ok(())
}

struct PipeSecurity {
    descriptor: PSECURITY_DESCRIPTOR,
}

impl Drop for PipeSecurity {
    fn drop(&mut self) {
        unsafe {
            if !self.descriptor.is_null() {
                LocalFree(self.descriptor as HLOCAL);
            }
        }
    }
}

pub(crate) fn create_private_pipe(name: &str, first: bool) -> io::Result<NamedPipeServer> {
    let sid = current_user_sid().map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "user SID unavailable"))?;
    let sddl = format!("D:P(A;;GA;;;{})", sid.text);
    let sddl_wide = wide_str(&sddl);
    let security = unsafe {
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl_wide.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        ) == 0
            || descriptor.is_null()
        {
            let _ = GetLastError();
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "could not build pipe security descriptor",
            ));
        }
        PipeSecurity { descriptor }
    };
    let mut attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: security.descriptor,
        bInheritHandle: 0,
    };
    let mut options = ServerOptions::new();
    options.first_pipe_instance(first);
    options.reject_remote_clients(true);
    let result = unsafe {
        options.create_with_security_attributes_raw(
            name,
            (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
        )
    };
    drop(security);
    result
}

