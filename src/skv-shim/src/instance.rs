//! Process control for the default configuration only. The kernel owns liveness.
use std::fs::{File, TryLockError};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use crate::connection::open_private;

const BUSY: &str = "another managed skv-shim instance is already running";
const BAD_STATE: &str = "could not verify managed skv-shim instance";
const STOP_FAILED: &str = "could not signal managed skv-shim instance";

pub(crate) fn transaction(dir: &Path) -> Result<File, String> {
    let guard = open_private(&dir.join("connect.lock"))?;
    guard.try_lock().map_err(|error| match error {
        TryLockError::WouldBlock => "another connect operation is in progress",
        TryLockError::Error(_) => "could not lock connection settings",
    })?;
    Ok(guard)
}

// Serialize publication with observation. In particular a new owner must clear
// any previous readiness stamp before a reader can observe its lifetime lock.
fn state(dir: &Path) -> Result<File, String> {
    let file = open_private(&dir.join("instance.state"))?;
    for _ in 0..100 {
        match file.try_lock() {
            Ok(()) => return Ok(file),
            Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(5)),
            Err(TryLockError::Error(_)) => return Err(BAD_STATE.into()),
        }
    }
    Err("managed skv-shim state is busy".into())
}

pub(crate) struct Instance {
    dir: PathBuf,
    signal: platform::Signal,
    _lifetime: File,
}

impl Instance {
    pub(crate) fn acquire(dir: &Path) -> Result<Self, String> {
        let mut record = state(dir)?;
        let lifetime = open_private(&dir.join("instance.lock"))?;
        let signal = platform::acquire(&lifetime)?;
        record.set_len(0).map_err(|_| BAD_STATE)?;
        writeln!(record, "{}", signal.id()).map_err(|_| BAD_STATE)?;
        Ok(Self {
            dir: dir.into(),
            signal,
            _lifetime: lifetime,
        })
    }

    pub(crate) fn ready(&self, fingerprint: &str) -> Result<(), String> {
        let mut record = state(&self.dir)?;
        record.set_len(0).map_err(|_| BAD_STATE)?;
        write!(record, "{}\n{fingerprint}", self.signal.id()).map_err(|_| BAD_STATE.into())
    }

    pub(crate) async fn stopped(&self) {
        #[cfg(windows)]
        self.signal.wait().await;
        // main installs SIGTERM before taking the lock on Unix.
        #[cfg(unix)]
        std::future::pending::<()>().await;
    }
}

fn inspect(dir: &Path, request_stop: bool) -> Result<Option<String>, String> {
    let record = state(dir)?;
    let lifetime = open_private(&dir.join("instance.lock"))?;
    if !platform::held(&lifetime)? {
        return Ok(None);
    }
    let mut stamp = String::new();
    record.take(256).read_to_string(&mut stamp).map_err(|_| BAD_STATE)?;
    let (id, fingerprint) = stamp.split_once('\n').ok_or(BAD_STATE)?;
    if request_stop {
        platform::request(&lifetime, id)?;
    }
    Ok(Some(fingerprint.to_owned()))
}

pub(crate) fn running(dir: &Path) -> Result<Option<String>, String> {
    inspect(dir, false)
}

pub(crate) async fn stop(dir: &Path) -> Result<(), String> {
    if inspect(dir, true)?.is_none() {
        return Ok(());
    }
    let lock = open_private(&dir.join("instance.lock"))?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while platform::held(&lock)? {
        if tokio::time::Instant::now() >= deadline {
            return Err("timed out waiting for managed skv-shim to stop".into());
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

pub(crate) fn spawn(remove_env: Option<&str>) -> Result<Child, String> {
    let exe = std::env::current_exe().map_err(|_| "could not locate skv-shim")?;
    let mut command = Command::new(exe);
    command.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    if let Some(name) = remove_env {
        command.env_remove(name);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        // Only async-signal-safe operations between fork and exec.
        unsafe {
            command.pre_exec(|| {
                if libc::setsid() == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
        use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
        // Redirecting the child's stdio does not clear inheritance on our own
        // pipe handles. A caller capturing connect output would wait for EOF
        // until the background Agent exits. This CLI spawns only the Agent.
        for handle in [
            std::io::stdin().as_raw_handle(),
            std::io::stdout().as_raw_handle(),
            std::io::stderr().as_raw_handle(),
        ] {
            if !handle.is_null() {
                unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
            }
        }
        command.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    command.spawn().map_err(|_| "could not start managed skv-shim".into())
}

#[cfg(unix)]
mod platform {
    use std::os::fd::AsRawFd;

    use super::{BAD_STATE, BUSY, File, STOP_FAILED};

    pub(super) struct Signal;

    impl Signal {
        pub(super) fn id(&self) -> u32 {
            std::process::id()
        }
    }

    // A POSIX record lock lets the caller ask the kernel for the owner PID.
    // Keep this inode separate from state: closing any fd for it in the
    // owning process would drop the lock.
    fn record_lock(file: &File, operation: libc::c_int) -> Result<libc::flock, String> {
        let mut lock: libc::flock = unsafe { std::mem::zeroed() };
        lock.l_type = libc::F_WRLCK as _;
        lock.l_whence = libc::SEEK_SET as _;
        lock.l_len = 1;
        if unsafe { libc::fcntl(file.as_raw_fd(), operation, &mut lock) } < 0 {
            return Err(if operation == libc::F_SETLK { BUSY } else { BAD_STATE }.into());
        }
        Ok(lock)
    }

    pub(super) fn acquire(file: &File) -> Result<Signal, String> {
        record_lock(file, libc::F_SETLK)?;
        Ok(Signal)
    }

    fn owner(file: &File) -> Result<Option<libc::pid_t>, String> {
        let lock = record_lock(file, libc::F_GETLK)?;
        if lock.l_type == libc::F_UNLCK as libc::c_short {
            return Ok(None);
        }
        if lock.l_type != libc::F_WRLCK as libc::c_short || lock.l_len != 1 || lock.l_pid <= 1 {
            return Err(BAD_STATE.into());
        }
        Ok(Some(lock.l_pid))
    }

    pub(super) fn held(file: &File) -> Result<bool, String> {
        Ok(owner(file)?.is_some())
    }

    pub(super) fn request(file: &File, id: &str) -> Result<(), String> {
        let Some(pid) = owner(file)? else {
            return Ok(());
        };
        if id != pid.to_string() {
            return Err(BAD_STATE.into());
        }
        #[cfg(target_os = "linux")]
        let result = {
            use std::os::fd::{FromRawFd, OwnedFd};

            // Pin the process, then recheck the lock before signaling. A PID
            // recycled after the recheck cannot redirect the signal.
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(STOP_FAILED.into());
            }
            let fd = unsafe { OwnedFd::from_raw_fd(fd as _) };
            if owner(file)? != Some(pid) {
                return Ok(());
            }
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    libc::SIGTERM,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            }
        };
        #[cfg(not(target_os = "linux"))]
        let result = unsafe { libc::kill(pid, libc::SIGTERM) };
        if result < 0 {
            return Err(STOP_FAILED.into());
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use std::ptr;
    use std::sync::Arc;

    use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError, LocalFree};
    use windows_sys::Win32::Security::Authorization::{
        ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
    };

    use super::{BAD_STATE, BUSY, File, STOP_FAILED, TryLockError};

    pub(super) struct Signal {
        id: String,
        event: Arc<OwnedHandle>,
    }

    impl Signal {
        pub(super) fn id(&self) -> &str {
            &self.id
        }

        pub(super) async fn wait(&self) {
            let event = self.event.clone();
            let _ = tokio::task::spawn_blocking(move || unsafe {
                WaitForSingleObject(event.as_raw_handle(), INFINITE)
            }).await;
        }
    }

    impl Drop for Signal {
        fn drop(&mut self) {
            // Release the blocking task on Ctrl+C and startup failures too.
            unsafe { SetEvent(self.event.as_raw_handle()) };
        }
    }

    fn name(id: &str) -> Vec<u16> {
        format!("Global\\skv-shim-stop-{id}\0").encode_utf16().collect()
    }

    pub(super) fn acquire(file: &File) -> Result<Signal, String> {
        file.try_lock().map_err(|_| BUSY)?;
        let mut random = [0u8; 16];
        getrandom::getrandom(&mut random).map_err(|_| BAD_STATE)?;
        let nonce = format!("{:032x}", u128::from_le_bytes(random));
        let event_name = name(&nonce);
        let id = format!("{}:{nonce}", std::process::id());
        let sid = crate::win::current_user_sid()?;
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{})\0", sid.text).encode_utf16().collect();
        unsafe {
            let mut descriptor = ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            ) == 0 {
                return Err(BAD_STATE.into());
            }
            let attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: descriptor,
                bInheritHandle: 0,
            };
            let event = CreateEventW(&attributes, 1, 0, event_name.as_ptr());
            let status = GetLastError();
            LocalFree(descriptor);
            if event.is_null() {
                return Err(BAD_STATE.into());
            }
            let event = Arc::new(OwnedHandle::from_raw_handle(event));
            if status == ERROR_ALREADY_EXISTS {
                return Err(BAD_STATE.into());
            }
            Ok(Signal { id, event })
        }
    }

    pub(super) fn held(file: &File) -> Result<bool, String> {
        match file.try_lock() {
            Ok(()) => Ok(false),
            Err(TryLockError::WouldBlock) => Ok(true),
            Err(TryLockError::Error(_)) => Err(BAD_STATE.into()),
        }
    }

    pub(super) fn request(_: &File, id: &str) -> Result<(), String> {
        let (_, nonce) = id.split_once(':').ok_or(BAD_STATE)?;
        if nonce.len() != 32 || !nonce.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BAD_STATE.into());
        }
        unsafe {
            let event = OpenEventW(EVENT_MODIFY_STATE, 0, name(nonce).as_ptr());
            if event.is_null() {
                return Err(STOP_FAILED.into());
            }
            let event = OwnedHandle::from_raw_handle(event);
            if SetEvent(event.as_raw_handle()) == 0 {
                return Err(STOP_FAILED.into());
            }
        }
        Ok(())
    }
}
